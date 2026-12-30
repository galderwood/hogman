//! CLI command handlers for Unified PO Box onboarding (`open`, `knock`, `approve`, `close`).
//!
//! Security invariants:
//! - Never prints or logs `hgd1.` door keys except to user stdout inside `run_pobox_open` and `run_pobox_open_show`.
//! - Shows the 6-digit full-transcript SAS code on both screens and requires explicit `[y/N]` confirmation.
//! - Displays every peer-supplied string (`handle`, `device_name`, `pen_slug`, `pen_apex`)
//!   exclusively via [`sanitize_cli_display`] (visibly escaping OSC 52, BiDi, and ANSI codes).
//! - Requires exact typed `SERVER` confirmation for `wants_host == true` join drops.

use std::collections::BTreeMap;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::bail;
use hogman_dag::CanonicalCbor;
use hogman_dag::pobox::{DoorKind, DoorOpenPayload, POBOX_ID_LEN};
use hogman_dag::{
    RESERVED_OWN_DEVICE_HANDLE, derive_pen_transport_key, normalize_and_validate_device_name,
    normalize_member_handle, normalize_member_handle_for_write,
};
use url::Url;
use zeroize::Zeroizing;

use crate::config::load_config;
use crate::ops::load_or_hydrate_directory;
use crate::ops::pobox_door::{
    DEFAULT_KNOCK_POLL_INTERVAL, DEFAULT_KNOCK_WAIT_DURATION, KNOCK_WAIT_TIMEOUT_MANUAL_SYNC_MSG,
    KNOCK_WAIT_TIMEOUT_MSG, KnockWaitOutcome, OWN_DEVICE_HANDLE_FLAG_ERR,
    OWN_DEVICE_SERVER_FLAG_ERR, OpenedPoboxDoor, OwnerRequestAction, PendingRestoreStatus,
    SubmittedKnock, VerifiedPoboxDrop, ack_pobox_door_drops, approve_pobox_join_drop,
    approve_pobox_owner_own_device_drop, backfill_join_drop_directory_if_missing,
    backfill_owner_own_device_directory_if_missing, close_pobox_door, fetch_and_verify_door_drops,
    fetch_and_verify_door_for_knock, format_duration_brief, forward_device_add_to_owner,
    inspect_pending_restore_for_handle, list_pobox_owner_requests, open_pobox_door,
    parse_door_id_hex, parse_pobox_door_ttl, poll_knock_pickup, process_pobox_owner_request,
    reconstruct_persisted_door, resolve_door_opener_key, submit_verified_pobox_knock,
    sweep_expired_doors, verify_typed_sas,
};
use crate::ops::{
    load_or_init_master_seed, load_owner_secret_key_opt, reconcile_retired_handles_with_state,
    resolve_pen, sync_authority_state_from_registry, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, KeychainStore, OwnerKeyVaultStore, SessionDeviceKeychains, delete_door_secret,
    list_door_index, load_door_secret, open_device_keychains,
};

use super::DEFAULT_REGISTRY_URL;
use super::style;
use super::terminal::{
    MAX_SECRET_LINE_BYTES, persist_identity_defaults_best_effort,
    prompt_device_name_proposal_with_io, prompt_handle_with_default_io,
    propose_default_device_name_with_store_and_config,
    propose_default_handle_with_store_and_config, read_bounded_secret_line, read_os_user_env,
    read_structured_secret_line_masked_sync, resolve_default_device_name_non_interactive,
    resolve_effective_pen_or_pick_with_io, sanitize_cli_display,
};

/// Abstract terminal I/O channel for interactive onboarding commands so prompts never hold
/// `stdin`/`stderr` locks across `.await` points and can be tested deterministically.
pub trait ApprovePromptIo {
    fn write_prompt(&mut self, text: &str) -> io::Result<()>;
    fn read_line(&mut self) -> io::Result<Option<String>>;
    fn write_output(&mut self, text: &str) -> io::Result<()>;
    fn read_secret_line(&mut self, _no_echo: bool) -> io::Result<Option<Zeroizing<String>>> {
        Ok(self.read_line()?.map(Zeroizing::new))
    }
    fn is_interactive(&self) -> bool {
        false
    }
    fn is_prompt_tty(&self) -> bool {
        self.is_interactive()
    }
    fn is_stderr_tty(&self) -> bool {
        false
    }
    fn use_stdout_color(&self) -> bool {
        false
    }
    fn use_stderr_color(&self) -> bool {
        false
    }
}

pub(super) struct StdApproveIo;

impl ApprovePromptIo for StdApproveIo {
    fn is_interactive(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn is_prompt_tty(&self) -> bool {
        io::stdin().is_terminal() && io::stderr().is_terminal()
    }

    fn is_stderr_tty(&self) -> bool {
        io::stderr().is_terminal()
    }

    fn use_stdout_color(&self) -> bool {
        style::stdout_color(false)
    }

    fn use_stderr_color(&self) -> bool {
        style::stderr_color(false)
    }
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

    fn read_secret_line(&mut self, no_echo: bool) -> io::Result<Option<Zeroizing<String>>> {
        let res = if no_echo {
            read_structured_secret_line_masked_sync("pass the door key via --stdin instead")
        } else {
            read_bounded_secret_line(io::stdin().lock(), MAX_SECRET_LINE_BYTES)
        };
        let secret = res?;
        if secret.is_empty() {
            Ok(None)
        } else {
            Ok(Some(secret))
        }
    }
}

/// Prompt asking the operator to confirm the displayed 6-digit verification code matches
/// the joining device.
pub const POBOX_SAS_CONFIRM_PROMPT: &str = "Does this code match the joining device? [y/N]: ";

fn format_drop_summary_with_color(
    drop: &VerifiedPoboxDrop,
    inherited_handle: Option<&str>,
    role_override: Option<&str>,
    use_color: bool,
) -> String {
    let kind = match drop.door_kind {
        DoorKind::JoinPen => "Join request",
        DoorKind::AddOwnDevice => "Add-own-device request",
    };
    let role = role_override.unwrap_or(if drop.knock.wants_host {
        "desktop (hosting enabled)"
    } else {
        "client-only"
    });
    let display_handle = inherited_handle.unwrap_or(&drop.knock.handle);
    format!(
        "{kind} for pen '{}':\n  Handle:      {}\n  Device:      {}\n  Role:        {role}\n  Fingerprint: {}\n  Verify code: {}\n",
        style::pen_name(&sanitize_cli_display(&drop.pen_slug), use_color),
        sanitize_cli_display(display_handle),
        sanitize_cli_display(&drop.knock.device_name),
        drop.fingerprint,
        style::code(&drop.sas, use_color),
    )
}

#[cfg(test)]
fn format_drop_summary(drop: &VerifiedPoboxDrop) -> String {
    format_drop_summary_with_color(drop, None, None, false)
}

pub(super) enum PromptOutcome {
    Matched(#[allow(dead_code)] String),
    Mismatch,
    Eof,
}

fn prompt_sas_confirm_outcome<IO: ApprovePromptIo>(io: &mut IO) -> io::Result<PromptOutcome> {
    io.write_prompt(POBOX_SAS_CONFIRM_PROMPT)?;
    let Some(line) = io.read_line()? else {
        return Ok(PromptOutcome::Eof);
    };
    let typed = line.trim().to_owned();
    if typed.eq_ignore_ascii_case("y") || typed.eq_ignore_ascii_case("yes") {
        Ok(PromptOutcome::Matched(typed))
    } else {
        Ok(PromptOutcome::Mismatch)
    }
}

#[cfg(test)]
fn prompt_sas_confirm<IO: ApprovePromptIo>(io: &mut IO) -> anyhow::Result<()> {
    match prompt_sas_confirm_outcome(io)? {
        PromptOutcome::Matched(_) => Ok(()),
        PromptOutcome::Mismatch => bail!("approval declined; canceled"),
        PromptOutcome::Eof => bail!("canceled (EOF)"),
    }
}

pub(super) fn prompt_exact_token<IO: ApprovePromptIo>(
    io: &mut IO,
    prompt: &str,
    expected: &str,
) -> io::Result<PromptOutcome> {
    io.write_prompt(prompt)?;
    let Some(line) = io.read_line()? else {
        return Ok(PromptOutcome::Eof);
    };
    let typed = line.trim().to_owned();
    if typed == expected {
        Ok(PromptOutcome::Matched(typed))
    } else {
        Ok(PromptOutcome::Mismatch)
    }
}

fn prompt_typed_sas_outcome<IO: ApprovePromptIo>(
    io: &mut IO,
    expected_sas: &str,
    prompt: &str,
) -> io::Result<PromptOutcome> {
    io.write_prompt(prompt)?;
    let Some(line) = io.read_line()? else {
        return Ok(PromptOutcome::Eof);
    };
    let typed = line.trim().to_owned();
    if verify_typed_sas(expected_sas, &typed) {
        Ok(PromptOutcome::Matched(typed))
    } else {
        Ok(PromptOutcome::Mismatch)
    }
}

#[cfg(test)]
fn prompt_confirm_server<IO: ApprovePromptIo>(
    io: &mut IO,
    drop: &VerifiedPoboxDrop,
) -> anyhow::Result<String> {
    let prompt = format!(
        "Type SERVER to approve server access for '{}' ({}) on *.{} for 90 days [anything else cancels]: ",
        sanitize_cli_display(&drop.knock.handle),
        sanitize_cli_display(&drop.knock.device_name),
        sanitize_cli_display(&drop.pen_apex),
    );
    match prompt_exact_token(io, &prompt, "SERVER")? {
        PromptOutcome::Matched(typed) => Ok(typed),
        PromptOutcome::Mismatch | PromptOutcome::Eof => {
            bail!("approval canceled (must type SERVER to approve server access)")
        }
    }
}

async fn run_with_stderr_spinner<T, F>(enabled: bool, label: &str, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    if !enabled {
        return fut.await;
    }
    struct ClearGuard;
    impl Drop for ClearGuard {
        fn drop(&mut self) {
            let mut stderr = io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        }
    }
    const FRAMES: [&str; 4] = ["|", "/", "-", "\\"];
    let clean_label = sanitize_cli_display(label);
    let _guard = ClearGuard;
    {
        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "\r[{}] {clean_label}", FRAMES[0]);
        let _ = stderr.flush();
    }
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    let mut idx: usize = 0;
    tokio::pin!(fut);
    loop {
        tokio::select! {
            res = &mut fut => return res,
            _ = ticker.tick() => {
                idx = idx.wrapping_add(1);
                let mut stderr = io::stderr().lock();
                let _ = write!(stderr, "\r[{}] {clean_label}", FRAMES[idx % FRAMES.len()]);
                let _ = stderr.flush();
            }
        }
    }
}

/// Metadata-only check returning `true` when this device holds active owner custody for
/// `group_id` (NEVER decrypts `HGO1` password-sealed owner vaults).
fn is_local_pen_owner(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
    group_id: hogman_dag::GroupId,
) -> bool {
    let expected_pk_owner = store
        .load_pen_authority_log_readonly(&group_id)
        .ok()
        .flatten()
        .map(|st| st.pk_owner())
        .or_else(|| store.get_pen(&group_id).map(|r| r.pk_owner));
    let Some(expected) = expected_pk_owner else {
        return false;
    };
    keychain
        .inspect_owner_state(group_id)
        .ok()
        .and_then(|info| info.active_pk_owner)
        == Some(expected)
}

/// Metadata-only check returning `true` when this device holds either active owner custody or a
/// crash-recovery staged pending owner key matching the pen's current `pk_owner` (NEVER decrypts
/// `HGO1` password-sealed owner vaults).
fn has_local_active_or_pending_owner_key(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
    group_id: hogman_dag::GroupId,
) -> bool {
    let expected_pk_owner = store
        .load_pen_authority_log_readonly(&group_id)
        .ok()
        .flatten()
        .map(|st| st.pk_owner())
        .or_else(|| store.get_pen(&group_id).map(|r| r.pk_owner));
    let Some(expected) = expected_pk_owner else {
        return false;
    };
    let Ok(info) = keychain.inspect_owner_state(group_id) else {
        return false;
    };
    info.active_pk_owner == Some(expected)
        || info
            .staged_sk
            .as_ref()
            .is_some_and(|s| s.pending_pk_owner == Some(expected))
}

fn format_open_door_own_device_handoff(
    opened: &OpenedPoboxDoor,
    header_line: &str,
    is_owner: bool,
    use_color: bool,
) -> String {
    let safe_slug = sanitize_cli_display(&opened.pen_slug);
    if is_owner {
        format!(
            "{header_line}\n\n  Door key: {}\n\nOn your other device:  hogman knock --stdin  (paste key; no handle needed)\nBack on this device:   hogman approve --pen {safe_slug}\nTo host on that box:   hogman server enable <handle> <device-name>  (after approval)\n",
            style::code(&opened.door_key, use_color),
        )
    } else {
        format!(
            "{header_line}\n\n  Door key: {}\n\nOn your other device:  hogman knock --stdin  (paste key; no handle needed)\nBack on this device:   hogman approve --pen {safe_slug}  (verifies code & sends request to pen owner)\n",
            style::code(&opened.door_key, use_color),
        )
    }
}

fn format_open_door_handoff(
    opened: &OpenedPoboxDoor,
    header_line: &str,
    use_color: bool,
) -> String {
    let you_run_line = "hogman approve (or press 'a' in hogman vt100) to match the 6-digit code";
    format!(
        "{header_line}\n\nSend this door key to the person/device joining:\n\n  {}\n\nThey run: hogman knock (paste the key at the prompt, then send you their 6-digit verify code)\nYou run:  {you_run_line}\nClose:    hogman close\n",
        style::code(&opened.door_key, use_color),
    )
}

/// Formats the post-approval `"Next steps:"` block printed at the end of human `hogman knock`
/// once the join request has been approved (`#6101`).
pub(crate) fn format_knock_approved_next_steps(
    pen_slug: &str,
    active_pen_count: usize,
    use_color: bool,
) -> String {
    let safe_slug = sanitize_cli_display(pen_slug);
    let styled_slug = style::pen_name(&safe_slug, use_color);
    let multi_pen_note = if active_pen_count > 1 {
        " (new pens start OFF by default in the extension)"
    } else {
        ""
    };
    format!(
        "\n{}\n  - Click the Hogman icon in your browser toolbar and toggle '{styled_slug}' ON to open shared apps{multi_pen_note}.\n  - Run 'hogman vt100' for your live pen dashboard (members, shares, messages), or 'hogman share list --pen {safe_slug}' for URLs.\n",
        style::heading("Next steps:", use_color),
    )
}

fn format_open_door_json(opened: &OpenedPoboxDoor) -> anyhow::Result<String> {
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "door_id": hex::encode(opened.door_id),
        "group_id": opened.group_id.to_hex(),
        "pen_slug": opened.pen_slug,
        "door_kind": match opened.door_kind {
            DoorKind::JoinPen => "join_pen",
            DoorKind::AddOwnDevice => "add_own_device",
        },
        "own_device": opened.door_kind == DoorKind::AddOwnDevice,
        "door_key": &*opened.door_key,
        "qr_text": &*opened.qr_text,
        "expires_at_unix": opened.expires_at_unix,
        "max_drops": opened.max_drops,
    }))?)
}

/// Runs `hogman open` to open a PO Box public drop-slot door and print the `hgd1.` key to stdout.
#[allow(clippy::too_many_arguments)]
pub async fn run_pobox_open<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    duration: Option<&str>,
    max_drops: Option<u8>,
    own_device: bool,
    io: &mut IO,
) -> anyhow::Result<OpenedPoboxDoor> {
    run_pobox_open_with_password_file(
        state_dir,
        allow_insecure_http,
        json,
        pen,
        duration,
        max_drops,
        own_device,
        None,
        io,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_pobox_open_with_password_file<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    duration: Option<&str>,
    max_drops: Option<u8>,
    own_device: bool,
    password_file: Option<&Path>,
    io: &mut IO,
) -> anyhow::Result<OpenedPoboxDoor> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = SessionDeviceKeychains::open(state_dir)?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http)?;
    let resolved = resolve_effective_pen_or_pick_with_io(
        &store,
        &config,
        pen,
        true,
        json,
        password_file,
        io,
    )?;
    let ttl_secs = parse_pobox_door_ttl(duration)?;

    // Pre-unlock password-sealed owner vault BEFORE starting the stderr spinner so the
    // 100 ms spinner never corrupts an interactive password prompt (`I-137` §4.2 #4).
    // Skipped for `--own-device` (signed strictly with `sk_transport`, zero `HGO1` unlock!)
    // and regular members / retired former owners (`require_active_owner = false`).
    if !own_device && let Ok(rec) = resolve_pen(&store, &resolved.pen) {
        let gid = rec.group_id;
        let pw_source = super::owner_unlock::PasswordSource::InteractiveOrFile {
            password_file,
            interactive: io.is_interactive() && !json,
        };
        super::owner_unlock::reconcile_and_unlock_pen_record(
            &mut store,
            &keychain,
            gid,
            false,
            &pw_source,
        )?;
    }

    let spin_label = format!("Opening door for '{}'...", resolved.pen);
    let opened = run_with_stderr_spinner(
        !json && io.is_stderr_tty(),
        &spin_label,
        open_pobox_door(
            &mut store,
            &keychain,
            &resolved.pen,
            ttl_secs,
            max_drops,
            own_device,
            allow_insecure_http,
        ),
    )
    .await?;

    if json {
        io.write_output(&format!("{}\n", format_open_door_json(&opened)?))?;
    } else {
        let dur_label = format_duration_brief(ttl_secs);
        let use_color = io.use_stdout_color();
        if opened.door_kind == DoorKind::AddOwnDevice {
            let header_line = format!(
                "Own-device door opened for pen '{}' (single-use, auto-closes in {dur_label}).",
                style::pen_name(&sanitize_cli_display(&opened.pen_slug), use_color),
            );
            io.write_output(&format_open_door_own_device_handoff(
                &opened,
                &header_line,
                is_local_pen_owner(&store, &keychain, opened.group_id),
                use_color,
            ))?;
        } else {
            let cap_label = if opened.max_drops == 1 {
                "single-use".to_owned()
            } else {
                format!("up to {} pending", opened.max_drops)
            };
            let header_line = format!(
                "Pen '{}' is now open to join requests (auto-closes in {dur_label}, {cap_label}).",
                style::pen_name(&sanitize_cli_display(&opened.pen_slug), use_color),
            );
            io.write_output(&format_open_door_handoff(&opened, &header_line, use_color))?;
        }
    }
    Ok(opened)
}

/// Runs `hogman open --show` to reconstruct and print the `hgd1.` key for the currently open
/// PO Box door on a pen without creating a second door.
pub async fn run_pobox_open_show<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    io: &mut IO,
) -> anyhow::Result<OpenedPoboxDoor> {
    let store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = open_device_keychains(state_dir)?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http)?;
    let resolved =
        resolve_effective_pen_or_pick_with_io(&store, &config, pen, true, json, None, io)?;
    let rec = resolve_pen(&store, &resolved.pen)?.clone();

    let now_unix = unix_now_secs();
    let target_gid_hex = rec.group_id.to_hex();
    let mut entries: Vec<_> = list_door_index(&store)?
        .into_iter()
        .filter(|e| e.group_id_hex == target_gid_hex && e.expires_at_unix > now_unix)
        .collect();
    entries.sort_by(|a, b| {
        b.expires_at_unix
            .cmp(&a.expires_at_unix)
            .then_with(|| a.door_id_hex.cmp(&b.door_id_hex))
    });

    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let spin_enabled = !json && io.is_stderr_tty();
    let spin_label = format!("Checking open door for '{}'...", rec.pen_slug);

    let mut saw_missing_secret = false;
    let mut cleaned_remote_closed = false;
    let mut found: Option<OpenedPoboxDoor> = None;

    for entry in entries {
        let Ok(door_id) = parse_door_id_hex(&entry.door_id_hex) else {
            continue;
        };
        let Some(reconstructed) =
            reconstruct_persisted_door(&store, &keychain, rec.group_id, &door_id)?
        else {
            saw_missing_secret = true;
            continue;
        };
        if reconstructed.expires_at_unix <= unix_now_secs() {
            let _ = delete_door_secret(&store, &keychain, &door_id);
            cleaned_remote_closed = true;
            continue;
        }
        match run_with_stderr_spinner(
            spin_enabled,
            &spin_label,
            client.pobox_get_door_payload(&door_id),
        )
        .await
        {
            Ok(None) => {
                let _ = delete_door_secret(&store, &keychain, &door_id);
                cleaned_remote_closed = true;
            }
            Ok(Some(_)) => {
                found = Some(reconstructed);
                break;
            }
            Err(err) => {
                io.write_prompt(&format!(
                    "Warning: could not verify door liveness on registry ({}); showing locally stored door key.\n",
                    sanitize_cli_display(&err.to_string()),
                ))?;
                found = Some(reconstructed);
                break;
            }
        }
    }

    let Some(opened) = found else {
        let open_cmd = if is_local_pen_owner(&store, &keychain, rec.group_id) {
            format!("hogman open --pen {}", rec.pen_slug)
        } else {
            format!("hogman open --own-device --pen {}", rec.pen_slug)
        };
        if saw_missing_secret {
            bail!(
                "pen '{}' has an open door index entry, but its local door key secret is unavailable on this device; run `hogman close --pen {}` and open a new door",
                rec.pen_slug,
                rec.pen_slug,
            );
        }
        if cleaned_remote_closed {
            bail!(
                "no open door for pen '{}' (previous door was already closed or expired); run `{open_cmd}` to open one",
                rec.pen_slug,
            );
        }
        bail!(
            "no open door for pen '{}'; run `{open_cmd}` to open one",
            rec.pen_slug,
        );
    };

    if json {
        io.write_output(&format!("{}\n", format_open_door_json(&opened)?))?;
    } else {
        let rem_label =
            format_duration_brief(opened.expires_at_unix.saturating_sub(unix_now_secs()));
        let use_color = io.use_stdout_color();
        if opened.door_kind == DoorKind::AddOwnDevice {
            let header_line = format!(
                "Own-device door open for pen '{}' (single-use, {rem_label} left).",
                style::pen_name(&sanitize_cli_display(&opened.pen_slug), use_color),
            );
            io.write_output(&format_open_door_own_device_handoff(
                &opened,
                &header_line,
                is_local_pen_owner(&store, &keychain, opened.group_id),
                use_color,
            ))?;
        } else {
            let cap_label = if opened.max_drops == 1 {
                "single-use".to_owned()
            } else {
                format!("up to {} pending", opened.max_drops)
            };
            let header_line = format!(
                "Pen '{}' has an open door for join requests ({rem_label} left, {cap_label}).",
                style::pen_name(&sanitize_cli_display(&opened.pen_slug), use_color),
            );
            io.write_output(&format_open_door_handoff(&opened, &header_line, use_color))?;
        }
    }
    Ok(opened)
}

/// Returns `true` iff closing `door_id` may need the local pen owner's signing key
/// (`false` when the stored `DoorOpenPayload.opener_pubkey` already matches `sk_member`).
fn door_close_may_need_owner_key(
    keychain: &SessionDeviceKeychains,
    group_id: hogman_dag::GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> bool {
    let Ok(master_seed) = load_or_init_master_seed(keychain) else {
        return true;
    };
    let sk_member = derive_pen_transport_key(&master_seed, &group_id);
    let stored_opener = load_door_secret(keychain, door_id)
        .ok()
        .flatten()
        .and_then(|s| DoorOpenPayload::from_canonical_cbor(&s.door_open_payload_cbor).ok())
        .map(|p| p.opener_pubkey);
    stored_opener != Some(sk_member.public_key())
}

async fn close_single_door_for_pen(
    state_dir: &Path,
    allow_insecure_http: bool,
    store: &mut ClientStore,
    keychain: &SessionDeviceKeychains,
    group_id: hogman_dag::GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<(String, bool)> {
    let rec = store
        .get_pen(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen {} not found in local store", group_id.to_hex()))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let sk_opener = resolve_door_opener_key(keychain, rec.group_id, door_id)?;
    let closed =
        close_pobox_door(store, keychain, &client, &sk_opener, &rec.group_id, door_id).await?;
    Ok((rec.pen_slug, closed))
}

/// Runs `hogman close` to close open PO Box door(s) remotely and wipe local ephemeral secrets.
///
/// With no arguments:
/// - 0 pens with open doors: prints `No open doors.` and returns `Ok(false)`.
/// - 1 pen with an open door: closes it immediately.
/// - 2+ pens with open doors: prompts to pick which pen (or `a` for all) on interactive TTYs;
///   fails closed listing open pens in non-interactive or `--json` mode.
#[allow(clippy::too_many_arguments)]
pub async fn run_pobox_close<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    all: bool,
    door_id_hex: Option<&str>,
    io: &mut IO,
) -> anyhow::Result<bool> {
    run_pobox_close_with_password_file(
        state_dir,
        allow_insecure_http,
        json,
        pen,
        all,
        door_id_hex,
        None,
        io,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_pobox_close_with_password_file<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    all: bool,
    door_id_hex: Option<&str>,
    password_file: Option<&Path>,
    io: &mut IO,
) -> anyhow::Result<bool> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = SessionDeviceKeychains::open(state_dir)?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let now_unix = unix_now_secs();
    let pw_source = super::owner_unlock::PasswordSource::InteractiveOrFile {
        password_file,
        interactive: io.is_interactive() && !json,
    };

    // Explicit `door_id` form (kept for scripts/bots targeting a specific door ID).
    if let Some(raw_id) = door_id_hex {
        let door_id = parse_door_id_hex(raw_id)?;
        let door_hex = hex::encode(door_id);
        let group_id = if let Some(explicit_pen) = pen {
            resolve_pen(&store, explicit_pen)?.group_id
        } else if let Some(entry) = list_door_index(&store)?
            .into_iter()
            .find(|e| e.door_id_hex.eq_ignore_ascii_case(&door_hex))
        {
            hogman_dag::GroupId::from_hex(&entry.group_id_hex)?
        } else {
            let config = load_config(state_dir, allow_insecure_http)?;
            let resolved = resolve_effective_pen_or_pick_with_io(
                &store,
                &config,
                None,
                true,
                json,
                password_file,
                io,
            )?;
            resolve_pen(&store, &resolved.pen)?.group_id
        };
        if door_close_may_need_owner_key(&keychain, group_id, &door_id) {
            super::owner_unlock::reconcile_and_unlock_pen_record(
                &mut store,
                &keychain,
                group_id,
                false,
                &pw_source,
            )?;
        }
        let spin_enabled = !json && io.is_stderr_tty();
        let (pen_slug, closed) = run_with_stderr_spinner(
            spin_enabled,
            "Closing door...",
            close_single_door_for_pen(
                state_dir,
                allow_insecure_http,
                &mut store,
                &keychain,
                group_id,
                &door_id,
            ),
        )
        .await?;
        if json {
            io.write_output(&format!(
                "{}\n",
                serde_json::to_string_pretty(&serde_json::json!({
                    "pen": pen_slug,
                    "door_id": door_hex,
                    "closed": closed,
                }))?
            ))?;
        } else if closed {
            io.write_output(&format!(
                "Closed door for pen '{}'.\n",
                sanitize_cli_display(&pen_slug),
            ))?;
        } else {
            io.write_output(&format!(
                "Door for pen '{}' was already closed or expired; local secret wiped.\n",
                sanitize_cli_display(&pen_slug),
            ))?;
        }
        return Ok(closed);
    }

    struct OpenPenDoors {
        group_id: hogman_dag::GroupId,
        doors: Vec<([u8; POBOX_ID_LEN], i64)>,
    }

    // Gather all locally tracked unexpired doors grouped by pen slug.
    let mut open_by_pen: BTreeMap<String, OpenPenDoors> = BTreeMap::new();
    for entry in list_door_index(&store)? {
        if entry.expires_at_unix <= now_unix {
            continue;
        }
        let Ok(door_id) = parse_door_id_hex(&entry.door_id_hex) else {
            continue;
        };
        let Ok(gid) = hogman_dag::GroupId::from_hex(&entry.group_id_hex) else {
            continue;
        };
        let slug = store
            .get_pen(&gid)
            .map(|r| r.pen_slug.clone())
            .unwrap_or_else(|| entry.group_id_hex.clone());
        open_by_pen
            .entry(slug)
            .or_insert_with(|| OpenPenDoors {
                group_id: gid,
                doors: Vec::new(),
            })
            .doors
            .push((door_id, entry.expires_at_unix));
    }

    // Determine target `(group_id, door_id)` list.
    let targets: Vec<(hogman_dag::GroupId, [u8; POBOX_ID_LEN])> = if let Some(explicit_pen) = pen {
        let rec = resolve_pen(&store, explicit_pen)?.clone();
        let Some(entry) = open_by_pen.remove(&rec.pen_slug) else {
            if json {
                io.write_output(&format!(
                    "{}\n",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "pen": rec.pen_slug,
                        "closed": false,
                        "doors": [],
                    }))?
                ))?;
            } else {
                io.write_output(&format!(
                    "No open door for pen '{}'.\n",
                    sanitize_cli_display(&rec.pen_slug),
                ))?;
            }
            return Ok(false);
        };
        entry
            .doors
            .into_iter()
            .map(|(id, _)| (rec.group_id, id))
            .collect()
    } else if all {
        if open_by_pen.is_empty() {
            if json {
                io.write_output(&format!(
                    "{}\n",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "closed": false,
                        "doors": [],
                    }))?
                ))?;
            } else {
                io.write_output("No open doors.\n")?;
            }
            return Ok(false);
        }
        open_by_pen
            .into_values()
            .flat_map(|entry| {
                let gid = entry.group_id;
                entry.doors.into_iter().map(move |(id, _)| (gid, id))
            })
            .collect()
    } else {
        match open_by_pen.len() {
            0 => {
                if json {
                    io.write_output(&format!(
                        "{}\n",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "closed": false,
                            "doors": [],
                        }))?
                    ))?;
                } else {
                    io.write_output("No open doors.\n")?;
                }
                return Ok(false);
            }
            1 => open_by_pen
                .into_values()
                .flat_map(|entry| {
                    let gid = entry.group_id;
                    entry.doors.into_iter().map(move |(id, _)| (gid, id))
                })
                .collect(),
            _ => {
                let ordered: Vec<(String, OpenPenDoors)> = open_by_pen.into_iter().collect();
                if json || !io.is_interactive() {
                    let slugs: Vec<String> = ordered
                        .iter()
                        .map(|(s, _)| sanitize_cli_display(s))
                        .collect();
                    bail!(
                        "multiple pens have open doors ({}); pass --pen <slug> or --all",
                        slugs.join(", ")
                    );
                }
                let mut menu = String::from("Multiple pens have open doors:\n");
                for (idx, (slug, entry)) in ordered.iter().enumerate() {
                    let max_exp = entry
                        .doors
                        .iter()
                        .map(|(_, exp)| *exp)
                        .max()
                        .unwrap_or(now_unix);
                    let rem = format_duration_brief(max_exp.saturating_sub(now_unix));
                    menu.push_str(&format!(
                        "  {}) {} ({rem} left)\n",
                        idx + 1,
                        sanitize_cli_display(slug),
                    ));
                }
                menu.push_str(&format!(
                    "Select pen to close [1-{}, a=all, or Enter to cancel]: ",
                    ordered.len()
                ));
                io.write_prompt(&menu)?;
                let Some(line) = io.read_line()? else {
                    io.write_output("Canceled.\n")?;
                    return Ok(false);
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    io.write_output("Canceled.\n")?;
                    return Ok(false);
                }
                if trimmed.eq_ignore_ascii_case("a") || trimmed.eq_ignore_ascii_case("all") {
                    ordered
                        .into_iter()
                        .flat_map(|(_, entry)| {
                            let gid = entry.group_id;
                            entry.doors.into_iter().map(move |(id, _)| (gid, id))
                        })
                        .collect()
                } else if let Ok(choice) = trimmed.parse::<usize>()
                    && (1..=ordered.len()).contains(&choice)
                {
                    let (_, entry) = ordered.into_iter().nth(choice - 1).expect("checked");
                    let gid = entry.group_id;
                    entry.doors.into_iter().map(|(id, _)| (gid, id)).collect()
                } else {
                    bail!(
                        "invalid selection '{}' (expected 1-{}, a, or Enter to cancel)",
                        sanitize_cli_display(trimmed),
                        ordered.len()
                    );
                }
            }
        }
    };

    // Pre-unlock any password-sealed owner vaults needed BEFORE starting the stderr spinner.
    for (gid, door_id) in &targets {
        if door_close_may_need_owner_key(&keychain, *gid, door_id) {
            super::owner_unlock::reconcile_and_unlock_pen_record(
                &mut store,
                &keychain,
                *gid,
                false,
                &pw_source,
            )?;
        }
    }

    let spin_enabled = !json && io.is_stderr_tty();
    let mut results: Vec<serde_json::Value> = Vec::with_capacity(targets.len());
    let mut any_closed = false;
    for (gid, door_id) in targets {
        let spin_label = store
            .get_pen(&gid)
            .map(|r| format!("Closing door for '{}'...", r.pen_slug))
            .unwrap_or_else(|| "Closing door...".to_owned());
        let (pen_slug, closed) = run_with_stderr_spinner(
            spin_enabled,
            &spin_label,
            close_single_door_for_pen(
                state_dir,
                allow_insecure_http,
                &mut store,
                &keychain,
                gid,
                &door_id,
            ),
        )
        .await?;
        any_closed |= closed;
        if json {
            results.push(serde_json::json!({
                "pen": pen_slug,
                "door_id": hex::encode(door_id),
                "closed": closed,
            }));
        } else if closed {
            io.write_output(&format!(
                "Closed door for pen '{}'.\n",
                sanitize_cli_display(&pen_slug),
            ))?;
        } else {
            io.write_output(&format!(
                "Door for pen '{}' was already closed or expired; local secret wiped.\n",
                sanitize_cli_display(&pen_slug),
            ))?;
        }
    }

    if json {
        if results.len() == 1 {
            io.write_output(&format!("{}\n", serde_json::to_string_pretty(&results[0])?))?;
        } else {
            io.write_output(&format!(
                "{}\n",
                serde_json::to_string_pretty(&serde_json::json!({
                    "closed": any_closed,
                    "doors": results,
                }))?
            ))?;
        }
    }
    Ok(any_closed)
}

/// Runs `hogman knock [hgd1....|--stdin] [--client-only] [--no-wait]`, prints sanitized pen
/// name and 6-digit SAS code (to stderr before polling when `--json` is set), and polls up to
/// `max_wait` (default 2 min) for pickup unless `--no-wait` is set.
#[allow(clippy::too_many_arguments)]
pub async fn run_pobox_knock<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    door_key_arg: Option<&str>,
    stdin: bool,
    handle: Option<&str>,
    device_name: Option<&str>,
    is_server: bool,
    no_wait: bool,
    auto_service_enabled: bool,
    registry_override: Option<Url>,
    max_wait: Option<Duration>,
    poll_interval: Option<Duration>,
    io: &mut IO,
) -> anyhow::Result<(SubmittedKnock, KnockWaitOutcome)> {
    run_pobox_knock_with_client_only(
        state_dir,
        allow_insecure_http,
        json,
        door_key_arg,
        stdin,
        handle,
        device_name,
        is_server,
        false,
        no_wait,
        auto_service_enabled,
        registry_override,
        max_wait,
        poll_interval,
        io,
    )
    .await
}

/// Same as [`run_pobox_knock`], supporting explicit `--client-only` opt-out from default-on
/// desktop hosting (`v0.2.15` §3.1).
#[allow(clippy::too_many_arguments)]
pub async fn run_pobox_knock_with_client_only<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    door_key_arg: Option<&str>,
    stdin: bool,
    handle: Option<&str>,
    device_name: Option<&str>,
    explicit_server: bool,
    client_only: bool,
    no_wait: bool,
    auto_service_enabled: bool,
    registry_override: Option<Url>,
    max_wait: Option<Duration>,
    poll_interval: Option<Duration>,
    io: &mut IO,
) -> anyhow::Result<(SubmittedKnock, KnockWaitOutcome)> {
    if explicit_server && client_only {
        bail!("--server and --client-only cannot be combined");
    }
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = open_device_keychains(state_dir)?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http)?;

    let prompted_interactively = !stdin && door_key_arg.is_none();
    let door_key: Zeroizing<String> = if stdin {
        io.read_secret_line(false)?
            .ok_or_else(|| anyhow::anyhow!("canceled (empty door key on stdin)"))?
    } else if let Some(key) = door_key_arg {
        io.write_prompt(&format!(
            "{}\n",
            style::dim(
                "Tip: run 'hogman knock' without the key (or --stdin) to avoid shell history.",
                io.use_stderr_color(),
            )
        ))?;
        Zeroizing::new(key.to_owned())
    } else {
        io.write_prompt("Door key (hgd1....): ")?;
        io.read_secret_line(true)?
            .ok_or_else(|| anyhow::anyhow!("canceled (EOF)"))?
    };
    let trimmed_key = door_key.trim_matches(|c: char| c.is_ascii_whitespace());
    let _ = hogman_dag::pobox::parse_door_key(trimmed_key)?;
    if prompted_interactively && !json {
        io.write_prompt(&format!(
            "{} Door key received (hgd1 format OK)\n",
            style::ok("✓", io.use_stderr_color())
        ))?;
    }

    let registry_url = match registry_override {
        Some(u) => u,
        None => match config.registry_url.as_deref() {
            Some(s) => Url::parse(s)?,
            None => Url::parse(DEFAULT_REGISTRY_URL)?,
        },
    };
    let client = RegistryClient::for_state_dir(state_dir, registry_url, allow_insecure_http)?;

    // Fetch and pin-verify `DoorOpenPayload` BEFORE prompting for handle so `AddOwnDevice` doors
    // skip the handle prompt completely, reject `--server`/`--handle` fail-closed, and work with
    // `hogman knock --stdin` without `--handle` (`#6111`).
    let verified_door = fetch_and_verify_door_for_knock(&client, trimmed_key).await?;
    let door_kind = verified_door.door.door_kind;

    let interactive = !stdin && io.is_interactive() && !json;
    let (effective_handle, wire_wants_host) = match door_kind {
        DoorKind::AddOwnDevice => {
            if explicit_server {
                bail!("{OWN_DEVICE_SERVER_FLAG_ERR}");
            }
            if handle.is_some() {
                bail!("{OWN_DEVICE_HANDLE_FLAG_ERR}");
            }
            if client_only && !json {
                io.write_prompt(
                    "Note: for own-device pairing, ask the pen owner to pass '--client-only' on 'hogman approve' (or run 'hogman server disable' after approval).\n",
                )?;
            }
            // Keep wire `wants_host == false` on AddOwnDevice for v0.2.14 compatibility (`§3.1`).
            (RESERVED_OWN_DEVICE_HANDLE.to_owned(), false)
        }
        DoorKind::JoinPen => {
            if stdin && handle.is_none() {
                bail!("--handle is required when using --stdin");
            }
            let os_user = read_os_user_env();
            let default_handle = propose_default_handle_with_store_and_config(
                Some(&store),
                &config,
                os_user.as_deref(),
            );
            let h = match handle {
                Some(h) => normalize_member_handle_for_write(h)?,
                None => prompt_handle_with_default_io(default_handle.as_deref(), io)?,
            };
            // Default-on desktop member hosting (`v0.2.15` §3.1): `wants_host = true` unless `--client-only`.
            (h, !client_only)
        }
    };
    let proposal = propose_default_device_name_with_store_and_config(Some(&store), &config);
    let effective_device_name = match device_name {
        Some(d) => normalize_and_validate_device_name(d)?,
        None if stdin || !io.is_interactive() => {
            resolve_default_device_name_non_interactive(&proposal)?
        }
        None => prompt_device_name_proposal_with_io(&proposal, io)?,
    };

    let submitted = submit_verified_pobox_knock(
        &mut store,
        &keychain,
        &client,
        verified_door,
        &effective_handle,
        &effective_device_name,
        wire_wants_host,
        allow_insecure_http,
    )
    .await?;

    // Never overwrite local `config.json` `default_handle` with the `"own-device"` wire placeholder.
    let handle_to_persist = if door_kind == DoorKind::AddOwnDevice {
        ""
    } else {
        effective_handle.as_str()
    };
    persist_identity_defaults_best_effort(
        state_dir,
        allow_insecure_http,
        handle_to_persist,
        &effective_device_name,
        interactive,
    );

    if json {
        io.write_prompt(&format!("Verification code: {}\n", submitted.sas))?;
    } else {
        let use_color = io.use_stdout_color();
        io.write_output(&format!(
            "Knocked on pen '{}' ({}).\n\n  Verify code: {}\n",
            style::pen_name(&sanitize_cli_display(&submitted.pen_slug), use_color),
            sanitize_cli_display(&submitted.pen_apex),
            style::code(&submitted.sas, use_color),
        ))?;
    }

    let outcome = if no_wait {
        KnockWaitOutcome::TimedOut
    } else {
        let master_seed = load_or_init_master_seed(&keychain)?;
        let sk_device = derive_pen_transport_key(&master_seed, &submitted.group_id);
        run_with_stderr_spinner(
            !json && io.is_stderr_tty(),
            "Waiting for owner approval...",
            poll_knock_pickup(
                &client,
                &sk_device,
                &submitted.group_id,
                &submitted.door_id,
                max_wait.unwrap_or(DEFAULT_KNOCK_WAIT_DURATION),
                poll_interval.unwrap_or(DEFAULT_KNOCK_POLL_INTERVAL),
            ),
        )
        .await?
    };

    if json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": submitted.group_id.to_hex(),
                "door_id": hex::encode(submitted.door_id),
                "pen_slug": submitted.pen_slug,
                "sas": submitted.sas,
                "device_pubkey": submitted.device_pubkey.to_hex(),
                "wants_host": submitted.wants_host,
                "outcome": match outcome {
                    KnockWaitOutcome::Approved => "approved",
                    KnockWaitOutcome::DoorClosedOrExpired => "door_closed_or_expired",
                    KnockWaitOutcome::TimedOut => "waiting_for_approval",
                },
            }))?
        ))?;
    } else {
        match outcome {
            KnockWaitOutcome::Approved => {
                let use_color = io.use_stdout_color();
                io.write_output(&format!(
                    "\n{} Approved for pen '{}'!\n",
                    style::ok("✓", use_color),
                    style::pen_name(&sanitize_cli_display(&submitted.pen_slug), use_color),
                ))?;
            }
            KnockWaitOutcome::DoorClosedOrExpired => {
                io.write_output("\nDoor closed or expired before approval completed.\n")?;
            }
            KnockWaitOutcome::TimedOut => {
                let msg = if auto_service_enabled {
                    KNOCK_WAIT_TIMEOUT_MSG
                } else {
                    KNOCK_WAIT_TIMEOUT_MANUAL_SYNC_MSG
                };
                io.write_output(&format!("\n{msg}\n"))?;
            }
        }
    }

    Ok((submitted, outcome))
}

/// Non-owner member `hogman approve` path: inspects open `AddOwnDevice` door drops, confirms
/// the 6-digit SAS code, rejects `wants_host == true`, acknowledges invalid/stale drops so the
/// 1/1 slot never wedges, and forwards verified requests to the pen owner's `pobox/owner` lane.
/// Never touches `sk_owner` or any `HGO1` owner vault.
async fn run_pobox_member_approve_drops<IO: ApprovePromptIo>(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    rec: &crate::state::PenClientRecord,
    client: &RegistryClient,
    json: bool,
    door_id_hex: Option<&str>,
    io: &mut IO,
) -> anyhow::Result<usize> {
    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);

    let door_ids: Vec<[u8; POBOX_ID_LEN]> = match door_id_hex {
        Some(raw) => vec![parse_door_id_hex(raw)?],
        None => list_door_index(store)?
            .into_iter()
            .filter(|e| e.group_id_hex == rec.group_id.to_hex())
            .filter_map(|e| parse_door_id_hex(&e.door_id_hex).ok())
            .collect(),
    };

    let mut forwarded = 0usize;
    let mut shown_any_prompt = false;
    let mut has_open_door = false;
    for door_id in door_ids {
        let batch = fetch_and_verify_door_drops(keychain, client, &sk_member, &door_id).await?;
        let mut bad_drop_ids: Vec<[u8; 32]> = Vec::new();
        if batch.door_kind == DoorKind::AddOwnDevice {
            bad_drop_ids.extend_from_slice(&batch.invalid_drop_ids);
        }
        let (authority_state, member_handle) = if batch.door_kind == DoorKind::AddOwnDevice
            && !batch.drops.is_empty()
        {
            let (st, _) =
                sync_authority_state_from_registry(store, client, &sk_member, &rec.group_id)
                    .await?;
            let handle = load_or_hydrate_directory(store, keychain, &st, Some(client), &sk_member)
                .await
                .ok()
                .and_then(|hydrated| {
                    hydrated
                        .snapshot
                        .members
                        .get(&rec.device_pubkey)
                        .and_then(|m| normalize_member_handle(&m.handle).ok())
                });
            (Some(st), handle)
        } else {
            (None, None)
        };
        let mut door_forwarded = false;
        let mut door_closed = false;
        let mut hit_eof = false;
        for drop in &batch.drops {
            if drop.door_kind != DoorKind::AddOwnDevice {
                continue;
            }
            if drop.door.opener_pubkey != rec.device_pubkey
                || drop.door.opener_pubkey != sk_member.public_key()
                || drop.knock.opener_pubkey != sk_member.public_key()
            {
                continue;
            }
            if drop.knock.wants_host {
                bad_drop_ids.push(drop.drop_id);
                io.write_prompt(&format!(
                    "Rejected AddOwnDevice drop for '{}': server/host role is forbidden.\n",
                    sanitize_cli_display(&drop.knock.device_name),
                ))?;
                continue;
            }
            if let Some(ref state) = authority_state {
                if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
                    bad_drop_ids.push(drop.drop_id);
                    io.write_prompt(&format!(
                        "Skipping previously revoked device {} ({}).\n",
                        sanitize_cli_display(&drop.knock.device_name),
                        drop.fingerprint,
                    ))?;
                    continue;
                }
                if state.active_devices().contains_key(&drop.knock.pk_device) {
                    bad_drop_ids.push(drop.drop_id);
                    io.write_prompt(&format!(
                        "Skipping already-active device {} ({}).\n",
                        sanitize_cli_display(&drop.knock.device_name),
                        drop.fingerprint,
                    ))?;
                    continue;
                }
            }
            if shown_any_prompt {
                io.write_prompt("\n")?;
            }
            shown_any_prompt = true;
            io.write_prompt(&format_drop_summary_with_color(
                drop,
                member_handle.as_deref(),
                Some("own-device (forwarded to pen owner)"),
                io.use_stderr_color(),
            ))?;
            match prompt_typed_sas_outcome(
                io,
                &drop.sas,
                "Type the 6-digit verify code to forward this device-add request to the pen owner [anything else skips]: ",
            )? {
                PromptOutcome::Matched(_) => {}
                PromptOutcome::Mismatch => {
                    io.write_prompt(
                        "Verification code mismatch; skipping own-device request.\n",
                    )?;
                    continue;
                }
                PromptOutcome::Eof => {
                    hit_eof = true;
                    break;
                }
            }
            let out =
                forward_device_add_to_owner(store, keychain, client, &sk_member, drop, true)
                    .await?;
            forwarded += 1;
            door_forwarded = true;
            door_closed = out.door_closed;
            if json {
                io.write_output(&format!(
                    "{}\n",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "action": "forwarded_to_owner",
                        "group_id": out.group_id.to_hex(),
                        "pen_slug": rec.pen_slug,
                        "msg_id": hex::encode(out.msg_id),
                        "device_pubkey": out.device_pubkey.to_hex(),
                        "device_name": out.device_name,
                        "door_closed": out.door_closed,
                    }))?
                ))?;
            } else {
                let safe_dev = sanitize_cli_display(&out.device_name);
                let safe_slug = sanitize_cli_display(&rec.pen_slug);
                io.write_output(&format!(
                    "Forwarded device-add request for '{safe_dev}' to the pen owner for approval in pen '{safe_slug}'.\nThe pen owner can approve it with: hogman approve --pen {safe_slug}\n",
                ))?;
            }
            if !out.door_closed {
                let short_door = &hex::encode(door_id)[..8];
                io.write_prompt(&format!(
                    "Warning: forwarded device-add request, but failed closing single-use door {short_door}; the door remains open and its local door secret was preserved so you can retry with `hogman close --pen {}`.\n",
                    sanitize_cli_display(&rec.pen_slug),
                ))?;
            }
            break;
        }
        if batch.door_kind == DoorKind::AddOwnDevice && !door_closed {
            has_open_door = true;
        }
        if !door_forwarded
            && !bad_drop_ids.is_empty()
            && let Err(err) =
                ack_pobox_door_drops(client, &sk_member, &rec.group_id, &door_id, &bad_drop_ids)
                    .await
        {
            let short_door = &hex::encode(door_id)[..8];
            io.write_prompt(&format!(
                "Warning: failed acknowledging invalid/rejected drops on door {short_door}: {err}\n",
            ))?;
        }
        if hit_eof {
            return Err(approve_pending_eof_error(
                io.is_interactive(),
                "own-device request(s)",
            ));
        }
    }

    if !json && !shown_any_prompt && forwarded == 0 {
        let safe_slug = sanitize_cli_display(&rec.pen_slug);
        let hint = if has_open_door {
            "Run 'hogman open --show' to view your active door key.".to_owned()
        } else {
            format!("Run 'hogman open --own-device --pen {safe_slug}' to open an own-device door.")
        };
        io.write_output(&format!(
            "No pending own-device requests for pen '{safe_slug}'.\n{hint}\n"
        ))?;
    }

    Ok(forwarded)
}

fn approve_pending_eof_error(is_interactive: bool, item_kind: &str) -> anyhow::Error {
    if is_interactive {
        anyhow::anyhow!("canceled (EOF) while pending {item_kind} await confirmation")
    } else {
        anyhow::anyhow!(
            "stdin reached EOF while pending {item_kind} require confirmation (non-interactive terminal); run `hogman approve` in an interactive terminal to verify the 6-digit code and confirm (or pipe explicit confirmation lines on stdin)"
        )
    }
}

/// Runs `hogman approve`:
/// - On a pen owner device: approves open `JoinPen` door drops, owner-opened `AddOwnDevice` door
///   drops directly in one step, and pending owner-lane `DeviceAddRequest`s.
/// - On a non-owner member device: verifies the 6-digit SAS on open `AddOwnDevice` door drops and
///   forwards the signed request to the pen owner's `hogman approve` queue (never touching `HGO1`).
pub async fn run_pobox_approve<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    door_id_hex: Option<&str>,
    no_auto_renew: bool,
    io: &mut IO,
) -> anyhow::Result<usize> {
    run_pobox_approve_with_password_file(
        state_dir,
        allow_insecure_http,
        json,
        pen,
        door_id_hex,
        false,
        no_auto_renew,
        None,
        io,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_pobox_approve_with_password_file<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    door_id_hex: Option<&str>,
    client_only: bool,
    no_auto_renew: bool,
    password_file: Option<&Path>,
    io: &mut IO,
) -> anyhow::Result<usize> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = SessionDeviceKeychains::open(state_dir)?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http)?;
    let resolved = resolve_effective_pen_or_pick_with_io(
        &store,
        &config,
        pen,
        true,
        json,
        password_file,
        io,
    )?;
    let rec = resolve_pen(&store, &resolved.pen)?.clone();
    let owner_info = keychain.inspect_owner_state(rec.group_id)?;
    owner_info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;

    // Non-owner member device: inspect open `AddOwnDevice` doors, verify 6-digit SAS, and
    // forward to the pen owner's `hogman approve` queue without ever touching `HGO1`.
    // Boxed so `run_pobox_approve_with_password_file`'s async state machine does not merge both
    // owner and member frames onto the stack (important on Windows' 1 MiB default thread stack).
    if !has_local_active_or_pending_owner_key(&store, &keychain, rec.group_id) {
        return Box::pin(run_pobox_member_approve_drops(
            &mut store,
            &keychain,
            &rec,
            &client,
            json,
            door_id_hex,
            io,
        ))
        .await;
    }

    let pw_source = super::owner_unlock::PasswordSource::InteractiveOrFile {
        password_file,
        interactive: io.is_interactive() && !json,
    };
    let mut cached_sk_owner: Option<hogman_dag::Ed25519SecretKey> = None;
    // Promote any crash-recovery staged pending owner key up front. Active owners with a locked
    // `HGO1` vault skip upfront unlock so `AddOwnDevice` doors authenticate `GET /drops`, `ack`,
    // and SAS via `sk_transport` and unlock `sk_owner` lazily only at commit time.
    if !is_local_pen_owner(&store, &keychain, rec.group_id) {
        super::owner_unlock::reconcile_and_unlock_pen_record(
            &mut store,
            &keychain,
            rec.group_id,
            true,
            &pw_source,
        )?;
        let sk = load_owner_secret_key_opt(&keychain, rec.group_id)?.ok_or_else(|| {
            anyhow::anyhow!(
                "owner signing key not found for pen '{}'",
                sanitize_cli_display(&rec.pen_slug)
            )
        })?;
        cached_sk_owner = Some(sk);
    }

    let mut approved_count = 0usize;
    let mut shown_any_prompt = false;
    let mut has_open_door = false;
    let mut emitted_any_action = false;

    // 1. Open `JoinPen` and owner-opened `AddOwnDevice` door drops.
    let door_ids: Vec<[u8; POBOX_ID_LEN]> = match door_id_hex {
        Some(raw) => vec![parse_door_id_hex(raw)?],
        None => list_door_index(&store)?
            .into_iter()
            .filter(|e| e.group_id_hex == rec.group_id.to_hex())
            .filter_map(|e| parse_door_id_hex(&e.door_id_hex).ok())
            .collect(),
    };
    for door_id in door_ids {
        // Unlock `sk_owner` up front ONLY when the door itself requires `sk_owner` (`JoinPen`).
        // Owner-opened `AddOwnDevice` doors authenticate `GET /drops`, `ack`, and `DELETE /doors/{id}`
        // via `sk_transport` (`resolve_door_opener_key`) and unlock `sk_owner` lazily at commit time.
        if door_close_may_need_owner_key(&keychain, rec.group_id, &door_id)
            && cached_sk_owner.is_none()
        {
            super::owner_unlock::reconcile_and_unlock_pen_record(
                &mut store,
                &keychain,
                rec.group_id,
                true,
                &pw_source,
            )?;
            let sk = load_owner_secret_key_opt(&keychain, rec.group_id)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "owner signing key not found for pen '{}'",
                    sanitize_cli_display(&rec.pen_slug)
                )
            })?;
            cached_sk_owner = Some(sk);
        }
        let sk_opener = resolve_door_opener_key(&keychain, rec.group_id, &door_id)?;
        let batch = fetch_and_verify_door_drops(&keychain, &client, &sk_opener, &door_id).await?;
        let (mut state, _) =
            sync_authority_state_from_registry(&mut store, &client, &sk_opener, &rec.group_id)
                .await?;
        let mut hydrated =
            load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_opener).await?;
        if batch.door_kind == DoorKind::JoinPen {
            reconcile_retired_handles_with_state(&state, &mut hydrated.snapshot, unix_now_secs());
        }
        let owner_handle = hydrated
            .snapshot
            .members
            .get(&rec.device_pubkey)
            .and_then(|m| normalize_member_handle(&m.handle).ok());

        let close_door_after = batch.max_drops == 1;
        let mut door_closed = false;
        let mut hit_eof = false;
        let mut stale_or_invalid_drop_ids: Vec<[u8; 32]> = Vec::new();
        if matches!(batch.door_kind, DoorKind::JoinPen | DoorKind::AddOwnDevice) {
            stale_or_invalid_drop_ids.extend_from_slice(&batch.invalid_drop_ids);
        }
        for drop in &batch.drops {
            match drop.door_kind {
                DoorKind::AddOwnDevice => {
                    if drop.door.opener_pubkey != rec.device_pubkey {
                        continue;
                    }
                    if drop.knock.wants_host {
                        stale_or_invalid_drop_ids.push(drop.drop_id);
                        io.write_prompt(&format!(
                            "Rejected AddOwnDevice drop for '{}': server/host role is forbidden.\n",
                            sanitize_cli_display(&drop.knock.device_name),
                        ))?;
                        continue;
                    }
                    if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
                        stale_or_invalid_drop_ids.push(drop.drop_id);
                        io.write_prompt(&format!(
                            "Skipping previously revoked device {} ({}).\n",
                            sanitize_cli_display(&drop.knock.device_name),
                            drop.fingerprint,
                        ))?;
                        continue;
                    }
                    if state.active_devices().contains_key(&drop.knock.pk_device) {
                        if hydrated
                            .snapshot
                            .members
                            .contains_key(&drop.knock.pk_device)
                        {
                            stale_or_invalid_drop_ids.push(drop.drop_id);
                            continue;
                        }
                        if shown_any_prompt {
                            io.write_prompt("\n")?;
                        }
                        shown_any_prompt = true;
                        io.write_prompt(&format_drop_summary_with_color(
                            drop,
                            owner_handle.as_deref(),
                            Some("own-device (backfill)"),
                            io.use_stderr_color(),
                        ))?;
                        io.write_prompt(&format!(
                            "NOTE: device '{}' is already active in Layer-0 but missing its encrypted directory entry under the owner's handle.\n",
                            sanitize_cli_display(&drop.knock.device_name),
                        ))?;
                        match prompt_typed_sas_outcome(
                            io,
                            &drop.sas,
                            "Type the 6-digit verify code to backfill this device under the owner handle [anything else skips]: ",
                        )? {
                            PromptOutcome::Matched(_) => {}
                            PromptOutcome::Mismatch => {
                                io.write_prompt(
                                    "Verification code mismatch; skipping own-device directory backfill.\n",
                                )?;
                                continue;
                            }
                            PromptOutcome::Eof => {
                                hit_eof = true;
                                break;
                            }
                        }
                        if cached_sk_owner.is_none() {
                            super::owner_unlock::reconcile_and_unlock_pen_record(
                                &mut store,
                                &keychain,
                                rec.group_id,
                                true,
                                &pw_source,
                            )?;
                            let sk =
                                load_owner_secret_key_opt(&keychain, rec.group_id)?.ok_or_else(
                                    || {
                                        anyhow::anyhow!(
                                            "owner signing key not found for pen '{}'",
                                            sanitize_cli_display(&rec.pen_slug)
                                        )
                                    },
                                )?;
                            cached_sk_owner = Some(sk);
                        }
                        let sk_owner = cached_sk_owner.as_ref().expect("unlocked");
                        match backfill_owner_own_device_directory_if_missing(
                            &mut store,
                            &keychain,
                            &client,
                            sk_owner,
                            &state,
                            &mut hydrated,
                            &rec.device_pubkey,
                            &drop.knock.pk_device,
                            drop.knock.device_name.clone(),
                            true,
                        )
                        .await
                        {
                            Ok(Some((backfilled_handle, _dir_seq))) => {
                                stale_or_invalid_drop_ids.push(drop.drop_id);
                                emitted_any_action = true;
                                if !json {
                                    io.write_output(&format!(
                                        "Backfilled directory entry for '{}' ({}).\n",
                                        sanitize_cli_display(&backfilled_handle),
                                        sanitize_cli_display(&drop.knock.device_name),
                                    ))?;
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                io.write_prompt(&format!(
                                    "Warning: skipping directory backfill for '{}': {err}\n",
                                    sanitize_cli_display(&drop.knock.device_name),
                                ))?;
                            }
                        }
                        continue;
                    }

                    if shown_any_prompt {
                        io.write_prompt("\n")?;
                    }
                    shown_any_prompt = true;
                    let own_role = if client_only {
                        "client-only (--client-only)"
                    } else {
                        "desktop (hosting enabled)"
                    };
                    io.write_prompt(&format_drop_summary_with_color(
                        drop,
                        owner_handle.as_deref(),
                        Some(own_role),
                        io.use_stderr_color(),
                    ))?;
                    match prompt_sas_confirm_outcome(io)? {
                        PromptOutcome::Matched(_) => {}
                        PromptOutcome::Mismatch => {
                            io.write_prompt("Skipped own-device request.\n")?;
                            continue;
                        }
                        PromptOutcome::Eof => {
                            hit_eof = true;
                            break;
                        }
                    }

                    // Lazy `sk_owner` unlock strictly at commit time for Layer-0 `AddDevice` + `PUT /directory`.
                    if cached_sk_owner.is_none() {
                        super::owner_unlock::reconcile_and_unlock_pen_record(
                            &mut store,
                            &keychain,
                            rec.group_id,
                            true,
                            &pw_source,
                        )?;
                        let sk = load_owner_secret_key_opt(&keychain, rec.group_id)?.ok_or_else(
                            || {
                                anyhow::anyhow!(
                                    "owner signing key not found for pen '{}'",
                                    sanitize_cli_display(&rec.pen_slug)
                                )
                            },
                        )?;
                        cached_sk_owner = Some(sk);
                    }
                    let sk_owner = cached_sk_owner.as_ref().expect("unlocked");
                    let approved = approve_pobox_owner_own_device_drop(
                        &mut store,
                        &keychain,
                        &client,
                        sk_owner,
                        &sk_opener,
                        drop,
                        true,
                        client_only,
                        no_auto_renew,
                    )
                    .await?;
                    approved_count += 1;

                    let (new_state, _) = sync_authority_state_from_registry(
                        &mut store,
                        &client,
                        sk_owner,
                        &rec.group_id,
                    )
                    .await?;
                    state = new_state;
                    hydrated = load_or_hydrate_directory(
                        &store,
                        &keychain,
                        &state,
                        Some(&client),
                        sk_owner,
                    )
                    .await?;

                    if json {
                        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&approved)?))?;
                    } else {
                        let safe_handle = sanitize_cli_display(&approved.handle);
                        let safe_device = sanitize_cli_display(&approved.device_name);
                        let safe_pen = sanitize_cli_display(&approved.pen_slug);
                        if approved.is_host {
                            io.write_output(&format!(
                                "Approved '{safe_handle}' ({safe_device}) for pen '{safe_pen}' (desktop hosting enabled).\nTo disable hosting on that device: hogman server disable {safe_handle} {safe_device}\n"
                            ))?;
                        } else {
                            io.write_output(&format!(
                                "Approved '{safe_handle}' ({safe_device}) for pen '{safe_pen}' (client-only).\nTo host on that device: hogman server enable {safe_handle} {safe_device}\n"
                            ))?;
                        }
                    }

                    if approved.door_closed {
                        door_closed = true;
                        break;
                    } else {
                        let short_door = &hex::encode(door_id)[..8];
                        io.write_prompt(&format!(
                            "Warning: approved device, but failed closing single-use door {short_door}; the door remains open and its local door secret was preserved so you can retry with `hogman close --pen {}`.\n",
                            sanitize_cli_display(&rec.pen_slug),
                        ))?;
                    }
                }
                DoorKind::JoinPen => {
                    if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
                        stale_or_invalid_drop_ids.push(drop.drop_id);
                        io.write_prompt(&format!(
                            "Skipping previously revoked device {} ({}).\n",
                            sanitize_cli_display(&drop.knock.device_name),
                            drop.fingerprint,
                        ))?;
                        continue;
                    }
                    let normalized_handle = match normalize_member_handle_for_write(&drop.knock.handle)
                    {
                        Ok(h) => h,
                        Err(err) => {
                            stale_or_invalid_drop_ids.push(drop.drop_id);
                            io.write_prompt(&format!(
                                "Skipping drop with invalid handle '{}': {err}\n",
                                sanitize_cli_display(&drop.knock.handle),
                            ))?;
                            continue;
                        }
                    };
                    if state.active_devices().contains_key(&drop.knock.pk_device) {
                        if hydrated
                            .snapshot
                            .members
                            .contains_key(&drop.knock.pk_device)
                        {
                            stale_or_invalid_drop_ids.push(drop.drop_id);
                            continue;
                        }
                        let confirm_owner_handle = if owner_handle.as_deref()
                            == Some(normalized_handle.as_str())
                        {
                            if shown_any_prompt {
                                io.write_prompt("\n")?;
                            }
                            shown_any_prompt = true;
                            io.write_prompt(&format!(
                                "WARNING: backfilling directory entry for '{}' ({}) uses the owner's handle; host/server role must be OFF.\n\n",
                                sanitize_cli_display(&normalized_handle),
                                sanitize_cli_display(&drop.knock.device_name),
                            ))?;
                            let prompt = "Type OWNER-HANDLE to backfill this device under the owner handle [anything else skips]: ";
                            match prompt_exact_token(io, prompt, "OWNER-HANDLE")? {
                                PromptOutcome::Matched(_) => true,
                                PromptOutcome::Mismatch => {
                                    io.write_prompt(
                                        "Owner-handle confirmation mismatch; skipping backfill.\n",
                                    )?;
                                    continue;
                                }
                                PromptOutcome::Eof => {
                                    hit_eof = true;
                                    break;
                                }
                            }
                        } else {
                            false
                        };
                        let confirmed_restore_handle = if hydrated.snapshot.uses_phase_b_identity()
                            && hydrated
                                .snapshot
                                .retired_handles
                                .contains_key(&normalized_handle)
                        {
                            let now_unix = unix_now_secs();
                            match store.get_pen(&rec.group_id).map_or(
                                PendingRestoreStatus::None,
                                |r| {
                                    inspect_pending_restore_for_handle(
                                        r,
                                        &hydrated.snapshot,
                                        &state,
                                        &normalized_handle,
                                        now_unix,
                                    )
                                },
                            ) {
                                PendingRestoreStatus::Active(pending) => {
                                    if shown_any_prompt {
                                        io.write_prompt("\n")?;
                                    }
                                    shown_any_prompt = true;
                                    let safe_handle = sanitize_cli_display(&normalized_handle);
                                    let mid_hex = hex::encode(pending.member_id);
                                    io.write_prompt(&format!(
                                        "WARNING: This approval RESTORES @{safe_handle}'s original identity (member_id {mid_hex}): they will inherit all app accounts keyed to @{safe_handle}.\n\n"
                                    ))?;
                                    let prompt = format!(
                                        "Type '{safe_handle}' to confirm restoring @{safe_handle}'s original identity [anything else skips]: "
                                    );
                                    match prompt_exact_token(io, &prompt, &normalized_handle)? {
                                        PromptOutcome::Matched(_) => {
                                            Some(normalized_handle.clone())
                                        }
                                        PromptOutcome::Mismatch => {
                                            io.write_prompt(
                                                "Restore handle confirmation mismatch; skipping backfill.\n",
                                            )?;
                                            continue;
                                        }
                                        PromptOutcome::Eof => {
                                            hit_eof = true;
                                            break;
                                        }
                                    }
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        let sk_owner = cached_sk_owner.as_ref().expect("JoinPen unlocked sk_owner");
                        match backfill_join_drop_directory_if_missing(
                            &mut store,
                            &keychain,
                            &client,
                            sk_owner,
                            &state,
                            &mut hydrated,
                            &rec.device_pubkey,
                            &drop.knock.pk_device,
                            normalized_handle.clone(),
                            drop.knock.device_name.clone(),
                            confirm_owner_handle,
                            confirmed_restore_handle.as_deref(),
                        )
                        .await
                        {
                            Ok(Some(_dir_seq)) => {
                                stale_or_invalid_drop_ids.push(drop.drop_id);
                                emitted_any_action = true;
                                if !json {
                                    io.write_output(&format!(
                                        "Backfilled directory entry for '{}' ({}).\n",
                                        sanitize_cli_display(&normalized_handle),
                                        sanitize_cli_display(&drop.knock.device_name),
                                    ))?;
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                io.write_prompt(&format!(
                                    "Warning: skipping directory backfill for '{}' ({}): {err}\n",
                                    sanitize_cli_display(&normalized_handle),
                                    sanitize_cli_display(&drop.knock.device_name),
                                ))?;
                            }
                        }
                        continue;
                    }

                    let now_unix = unix_now_secs();
                    let active_pending_restore = if hydrated.snapshot.uses_phase_b_identity()
                        && hydrated
                            .snapshot
                            .retired_handles
                            .contains_key(&normalized_handle)
                    {
                        let status = store.get_pen(&rec.group_id).map_or(
                            PendingRestoreStatus::None,
                            |r| {
                                inspect_pending_restore_for_handle(
                                    r,
                                    &hydrated.snapshot,
                                    &state,
                                    &normalized_handle,
                                    now_unix,
                                )
                            },
                        );
                        match status {
                            PendingRestoreStatus::Active(pending) => Some(pending),
                            PendingRestoreStatus::Expired => {
                                store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
                                    updated_rec.prune_expired_pending_restores(now_unix);
                                    Ok(())
                                })?;
                                bail!(
                                    "Handle '@{normalized_handle}' was previously retired in pen '{}' and its 7-day `hogman member restore` window expired; refusing to approve. Run `hogman member restore {normalized_handle} --pen {}` again if you still intend to restore the returning member, or have them choose a different handle.",
                                    rec.pen_slug,
                                    rec.pen_slug
                                );
                            }
                            PendingRestoreStatus::Stale => {
                                let key = normalized_handle.clone();
                                store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
                                    updated_rec.prune_expired_pending_restores(now_unix);
                                    updated_rec.pending_restored_member_ids.remove(&key);
                                    Ok(())
                                })?;
                                bail!(
                                    "Handle '@{normalized_handle}' was previously retired in pen '{}' and cannot be reused (prevents account-takeover collisions in apps using X-Hogman-Handle). Choose a different handle, or run `hogman member restore {normalized_handle} --pen {}` to deliberately restore the returning member.",
                                    rec.pen_slug,
                                    rec.pen_slug
                                );
                            }
                            PendingRestoreStatus::None => {
                                bail!(
                                    "Handle '@{normalized_handle}' was previously retired in pen '{}' and cannot be reused (prevents account-takeover collisions in apps using X-Hogman-Handle). Choose a different handle, or run `hogman member restore {normalized_handle} --pen {}` to deliberately restore the returning member.",
                                    rec.pen_slug,
                                    rec.pen_slug
                                );
                            }
                        }
                    } else {
                        None
                    };

                    if shown_any_prompt {
                        io.write_prompt("\n")?;
                    }
                    shown_any_prompt = true;
                    let is_owner_collision =
                        owner_handle.as_deref() == Some(normalized_handle.as_str());
                    let join_role = if is_owner_collision {
                        "client-only (owner-handle collision)"
                    } else if !drop.knock.wants_host {
                        "client-only"
                    } else if client_only {
                        "client-only (--client-only)"
                    } else if !hydrated.snapshot.members_can_host {
                        "client-only (pen policy members_can_host=off)"
                    } else {
                        "desktop (hosting enabled)"
                    };
                    io.write_prompt(&format_drop_summary_with_color(
                        drop,
                        None,
                        Some(join_role),
                        io.use_stderr_color(),
                    ))?;
                    if let Some(pending) = active_pending_restore {
                        let safe_handle = sanitize_cli_display(&normalized_handle);
                        let mid_hex = hex::encode(pending.member_id);
                        io.write_prompt(&format!(
                            "\nWARNING: This approval RESTORES @{safe_handle}'s original identity (member_id {mid_hex}): they will inherit all app accounts keyed to @{safe_handle}.\n\n"
                        ))?;
                    }
                    match prompt_sas_confirm_outcome(io)? {
                        PromptOutcome::Matched(_) => {}
                        PromptOutcome::Mismatch => {
                            io.write_prompt("Skipped join request.\n")?;
                            continue;
                        }
                        PromptOutcome::Eof => {
                            hit_eof = true;
                            break;
                        }
                    }

                    let confirmed_restore_handle = if let Some(pending) = active_pending_restore {
                        let safe_handle = sanitize_cli_display(&normalized_handle);
                        let mid_hex = hex::encode(pending.member_id);
                        let prompt = format!(
                            "Type '{safe_handle}' to confirm restoring @{safe_handle}'s original identity (member_id {mid_hex}) [anything else skips]: "
                        );
                        match prompt_exact_token(io, &prompt, &normalized_handle)? {
                            PromptOutcome::Matched(_) => Some(normalized_handle.clone()),
                            PromptOutcome::Mismatch => {
                                io.write_prompt(
                                    "Restore handle confirmation mismatch; skipping drop.\n",
                                )?;
                                continue;
                            }
                            PromptOutcome::Eof => {
                                hit_eof = true;
                                break;
                            }
                        }
                    } else {
                        None
                    };

                    let confirm_owner_handle = if is_owner_collision {
                        io.write_prompt(&format!(
                            "\nWARNING: knock for '{}' uses the owner's handle; host/server role will be forced OFF.\n\n",
                            sanitize_cli_display(&normalized_handle),
                        ))?;
                        let prompt = "Type OWNER-HANDLE to approve this device under the owner handle [anything else skips]: ";
                        match prompt_exact_token(io, prompt, "OWNER-HANDLE")? {
                            PromptOutcome::Matched(_) => true,
                            PromptOutcome::Mismatch => {
                                io.write_prompt(
                                    "Owner-handle confirmation mismatch; skipping drop.\n",
                                )?;
                                continue;
                            }
                            PromptOutcome::Eof => {
                                hit_eof = true;
                                break;
                            }
                        }
                    } else {
                        false
                    };

                    let sk_owner = cached_sk_owner.as_ref().expect("JoinPen unlocked sk_owner");
                    let approved = approve_pobox_join_drop(
                        &mut store,
                        &keychain,
                        &client,
                        sk_owner,
                        drop,
                        true,
                        client_only,
                        None,
                        confirm_owner_handle,
                        confirmed_restore_handle.as_deref(),
                        close_door_after,
                        no_auto_renew,
                    )
                    .await?;
                    approved_count += 1;

                    let (new_state, _) = sync_authority_state_from_registry(
                        &mut store,
                        &client,
                        sk_owner,
                        &rec.group_id,
                    )
                    .await?;
                    state = new_state;
                    hydrated = load_or_hydrate_directory(
                        &store,
                        &keychain,
                        &state,
                        Some(&client),
                        sk_owner,
                    )
                    .await?;

                    if json {
                        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&approved)?))?;
                    } else {
                        io.write_output(&format!(
                            "Approved '{}' ({}) for pen '{}'.\n",
                            sanitize_cli_display(&approved.handle),
                            sanitize_cli_display(&approved.device_name),
                            sanitize_cli_display(&approved.pen_slug),
                        ))?;
                    }

                    if approved.door_closed {
                        door_closed = true;
                        break;
                    } else if close_door_after {
                        let short_door = &hex::encode(door_id)[..8];
                        io.write_prompt(&format!(
                            "Warning: approved device, but failed closing single-use door {short_door}; the door remains open and its local door secret was preserved so you can retry with `hogman close --pen {}`.\n",
                            sanitize_cli_display(&rec.pen_slug),
                        ))?;
                    }
                }
            }
        }

        if matches!(batch.door_kind, DoorKind::JoinPen | DoorKind::AddOwnDevice) && !door_closed {
            has_open_door = true;
        }
        if !door_closed
            && !stale_or_invalid_drop_ids.is_empty()
            && let Err(err) = ack_pobox_door_drops(
                &client,
                &sk_opener,
                &rec.group_id,
                &door_id,
                &stale_or_invalid_drop_ids,
            )
            .await
        {
            let short_door = &hex::encode(door_id)[..8];
            io.write_prompt(&format!(
                "Warning: failed acknowledging stale/invalid drops on door {short_door}: {err}\n",
            ))?;
        }
        if hit_eof {
            return Err(approve_pending_eof_error(
                io.is_interactive(),
                "join request(s)",
            ));
        }
    }

    // 2. Owner-lane `DeviceAddRequest` envelopes (`pobox/owner`).
    if cached_sk_owner.is_none() {
        super::owner_unlock::reconcile_and_unlock_pen_record(
            &mut store,
            &keychain,
            rec.group_id,
            true,
            &pw_source,
        )?;
        let sk = load_owner_secret_key_opt(&keychain, rec.group_id)?.ok_or_else(|| {
            anyhow::anyhow!(
                "owner signing key not found for pen '{}'",
                sanitize_cli_display(&rec.pen_slug)
            )
        })?;
        cached_sk_owner = Some(sk);
    }
    let sk_owner = cached_sk_owner.as_ref().expect("unlocked");
    let req_batch =
        list_pobox_owner_requests(&mut store, &keychain, &client, sk_owner, &rec.group_id).await?;
    for req in &req_batch.requests {
        let needs_prompt = !req.already_active && !req.already_revoked;
        if needs_prompt {
            if shown_any_prompt {
                io.write_prompt("\n")?;
            }
            shown_any_prompt = true;
            let members_can_host = store
                .get_pen(&rec.group_id)
                .and_then(|r| r.directory.as_ref())
                .is_none_or(|d| d.members_can_host);
            let owner_req_role = if client_only {
                "client-only (--client-only)"
            } else if !members_can_host {
                "client-only (pen policy members_can_host=off)"
            } else {
                "desktop (hosting enabled)"
            };
            io.write_prompt(&format!(
                "Owner device-add request for pen '{}':\n  Requested by: @{}/{} (from directory)\n  New device:   {} [{}]\n  Role:         {owner_req_role}\n\nApprove this device? [y/N]: ",
                style::pen_name(&sanitize_cli_display(&rec.pen_slug), io.use_stderr_color()),
                sanitize_cli_display(&req.authoritative_handle),
                sanitize_cli_display(&req.requester_device_name),
                sanitize_cli_display(&req.knock.device_name),
                req.fingerprint,
            ))?;
            let Some(line) = io.read_line()? else {
                return Err(approve_pending_eof_error(
                    io.is_interactive(),
                    "device-add request(s)",
                ));
            };
            let trimmed = line.trim();
            if !trimmed.eq_ignore_ascii_case("y") && !trimmed.eq_ignore_ascii_case("yes") {
                continue;
            }
        }
        let action = process_pobox_owner_request(
            &mut store,
            &keychain,
            &client,
            sk_owner,
            req,
            client_only,
            no_auto_renew,
        )
        .await?;
        match action {
            OwnerRequestAction::ApprovedAndAcked(approved) => {
                approved_count += 1;
                if json {
                    io.write_output(&format!("{}\n", serde_json::to_string_pretty(&approved)?))?;
                } else {
                    io.write_output(&format!(
                        "Approved device '{}' for '{}' in pen '{}'.\n",
                        sanitize_cli_display(&approved.device_name),
                        sanitize_cli_display(&approved.handle),
                        sanitize_cli_display(&approved.pen_slug),
                    ))?;
                }
            }
            OwnerRequestAction::BackfilledDirectoryAndAcked {
                handle,
                device_name,
                ..
            } => {
                emitted_any_action = true;
                if !json {
                    io.write_output(&format!(
                        "Backfilled directory entry for '{}' ({}) and acknowledged.\n",
                        sanitize_cli_display(&handle),
                        sanitize_cli_display(&device_name),
                    ))?;
                }
            }
            OwnerRequestAction::AutoAckedAlreadyPresent { .. }
            | OwnerRequestAction::AutoAckedRevoked { .. } => {}
        }
    }

    if !json && !shown_any_prompt && approved_count == 0 && !emitted_any_action {
        let safe_slug = sanitize_cli_display(&rec.pen_slug);
        let hint = if has_open_door {
            "Run 'hogman open --show' to view your active door key."
        } else {
            "Run 'hogman open' to open a door."
        };
        io.write_output(&format!(
            "No pending join requests for pen '{safe_slug}'.\n{hint}\n"
        ))?;
    }

    Ok(approved_count)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;

    use hogman_dag::pobox::{DoorOpenPayload, KnockPayload, POBOX_VERSION};
    use hogman_dag::{
        Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId, HybridKemKeyPair, SigAlg,
        sign_device_pop,
    };

    use super::*;
    use crate::ops::pobox_door::submit_pobox_knock;
    use crate::state::open_device_keychains;

    struct ScriptedIo {
        prompts: String,
        output: String,
        replies: VecDeque<String>,
        interactive: bool,
    }

    impl ScriptedIo {
        fn new(replies: &[&str]) -> Self {
            Self {
                prompts: String::new(),
                output: String::new(),
                replies: replies.iter().map(|s| (*s).to_owned()).collect(),
                interactive: false,
            }
        }

        fn new_interactive(replies: &[&str]) -> Self {
            Self {
                prompts: String::new(),
                output: String::new(),
                replies: replies.iter().map(|s| (*s).to_owned()).collect(),
                interactive: true,
            }
        }
    }

    impl ApprovePromptIo for ScriptedIo {
        fn is_interactive(&self) -> bool {
            self.interactive
        }

        fn write_prompt(&mut self, text: &str) -> io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }

        fn read_line(&mut self) -> io::Result<Option<String>> {
            Ok(self.replies.pop_front())
        }

        fn write_output(&mut self, text: &str) -> io::Result<()> {
            self.output.push_str(text);
            Ok(())
        }
    }

    #[test]
    fn sanitize_cli_display_visibly_escapes_osc52_bidi_and_ansi() {
        let osc52 = "alice\x1b]52;c;ZXZpbA==\x07";
        let escaped_osc = sanitize_cli_display(osc52);
        assert!(!escaped_osc.contains('\x1b'));
        assert!(!escaped_osc.contains('\x07'));
        assert!(escaped_osc.contains("\\u{1b}"));
        assert!(escaped_osc.contains("\\u{7}"));
        assert!(escaped_osc.contains("alice"));

        let bidi = "bob\u{202e}txt";
        let escaped_bidi = sanitize_cli_display(bidi);
        assert!(!escaped_bidi.contains('\u{202e}'));
        assert!(escaped_bidi.contains("\\u{202e}"));
        assert!(escaped_bidi.contains("bob"));

        let ansi = "\x1b[31mred\x1b[0m";
        let escaped_ansi = sanitize_cli_display(ansi);
        assert!(!escaped_ansi.contains('\x1b'));
        assert!(escaped_ansi.contains("\\u{1b}"));
        assert!(escaped_ansi.contains("red"));
    }

    #[test]
    fn prompt_sas_confirm_and_confirm_server_enforce_strict_checks() {
        let mut io_ok = ScriptedIo::new(&["y\n"]);
        assert!(prompt_sas_confirm(&mut io_ok).is_ok());

        let mut io_yes = ScriptedIo::new(&["YES\n"]);
        assert!(prompt_sas_confirm(&mut io_yes).is_ok());

        let mut io_bad = ScriptedIo::new(&["n\n"]);
        assert!(prompt_sas_confirm(&mut io_bad).is_err());

        let mut io_empty = ScriptedIo::new(&["\n"]);
        assert!(prompt_sas_confirm(&mut io_empty).is_err());

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let gid = GroupId::generate().unwrap();
        let door_kp = HybridKemKeyPair::generate().unwrap();
        let dev_kp = HybridKemKeyPair::generate().unwrap();
        let dev_ek = dev_kp.public_key().unwrap();
        let door = DoorOpenPayload {
            version: POBOX_VERSION,
            door_id: [1u8; POBOX_ID_LEN],
            group_id: gid,
            genesis_hash: EntryHash([2u8; 32]),
            owner_epoch: 1,
            pk_owner: sk_owner.public_key(),
            genesis_pk_owner: None,
            owner_ek_hash: None,
            pen_slug: "farm".to_owned(),
            pen_apex: crate::cli::DEFAULT_PEN_APEX.to_owned(),
            relay_urls: vec!["https://relay.example".to_owned()],
            door_kind: DoorKind::JoinPen,
            opener_pubkey: sk_owner.public_key(),
            door_ek: door_kp.public_key().unwrap(),
            opened_at_unix: 100,
            expires_at_unix: 700,
            max_drops: 10,
            sig: Ed25519Signature([0u8; 64]),
        };
        let knock = KnockPayload {
            version: POBOX_VERSION,
            door_id: [1u8; POBOX_ID_LEN],
            group_id: gid,
            opener_pubkey: sk_owner.public_key(),
            pk_device: sk_dev.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: dev_ek.clone(),
            device_pop: sign_device_pop(&sk_dev, &gid, &dev_ek).unwrap(),
            handle: "alice".to_owned(),
            device_name: "srv1".to_owned(),
            wants_host: true,
            sent_at_unix: 100,
            sig: Ed25519Signature([0u8; 64]),
        };
        let drop = VerifiedPoboxDrop {
            drop_id: [0u8; 32],
            door_id: [1u8; POBOX_ID_LEN],
            door_kind: DoorKind::JoinPen,
            group_id: gid,
            pen_slug: "farm\x1b]52;c;xx\x07".to_owned(),
            pen_apex: crate::cli::DEFAULT_PEN_APEX.to_owned(),
            door_open_payload_cbor: Vec::new(),
            door,
            knock,
            sas: "123-456".to_owned(),
            fingerprint: "abcd".to_owned(),
        };

        let summary = format_drop_summary(&drop);
        assert!(!summary.contains('\x1b'));
        assert!(!summary.contains('\x07'));
        assert!(summary.contains("\\u{1b}"));
        assert!(summary.contains("Verify code: 123-456"));

        let mut io_srv_bad = ScriptedIo::new(&["server\n"]);
        assert!(prompt_confirm_server(&mut io_srv_bad, &drop).is_err());

        let mut io_srv_ok = ScriptedIo::new(&["SERVER\n"]);
        assert_eq!(
            prompt_confirm_server(&mut io_srv_ok, &drop).unwrap(),
            "SERVER"
        );
    }

    struct LocalTestDir(std::path::PathBuf);

    impl LocalTestDir {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hogman-cli-knock-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for LocalTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct LocalPenFixture {
        owner_dir: LocalTestDir,
        sk_owner: Ed25519SecretKey,
        registry_url: Url,
        mock: std::sync::Arc<std::sync::Mutex<hogman_test_support::pobox_door_mock::MockState>>,
        _server: tokio::task::JoinHandle<()>,
    }

    async fn setup_local_pen_fixture() -> LocalPenFixture {
        use hogman_dag::{
            DirectorySnapshot, GeneratedRecoveryBundle, Gmk, LogOp, MemberProfile,
            PROTOCOL_VERSION, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
            compute_key_commit, compute_owner_ek_hash, encrypt_directory,
            sign_genesis_freshness_attestation, sign_pen_slug_binding, wrap_gmk,
        };
        use std::sync::{Arc, Mutex};

        let owner_dir = LocalTestDir::new("owner");
        let mut store = ClientStore::open(owner_dir.path().to_path_buf()).unwrap();
        let kc = open_device_keychains(owner_dir.path()).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_kp = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kp.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
        let gmk = Gmk::generate().unwrap();

        let master_seed = load_or_init_master_seed(&kc).unwrap();
        let sk_owner_dev = derive_pen_transport_key(&master_seed, &group_id);
        let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
        let owner_dev_ek = owner_dev_kem.public_key().unwrap();
        let owner_dev_pop = sign_device_pop(&sk_owner_dev, &group_id, &owner_dev_ek).unwrap();
        let owner_wrap = wrap_gmk(
            &gmk,
            &owner_dev_ek,
            &group_id,
            1,
            1,
            &sk_owner_dev.public_key(),
        )
        .unwrap();
        let rec_wrap = wrap_gmk(&gmk, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery).unwrap();

        let mut dir_snap = DirectorySnapshot {
            pen_name: "farm".to_owned(),
            pen_slug: "farm".to_owned(),
            owner_ek: Some(owner_ek),
            allowed_relay_urls: vec!["https://relay.example".to_owned()],
            pen_slug_binding: Some(sign_pen_slug_binding(&sk_owner, group_id, 1, "farm").unwrap()),
            ..Default::default()
        };
        dir_snap.members.insert(
            sk_owner_dev.public_key(),
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-box".to_owned(),
                member_id: None,
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap).unwrap();

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(owner_wrap.wrap_alg),
            op: LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery,
                enc_dk_recovery: rb.enc_dk_recovery,
                initial_device_pubkey: sk_owner_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_dev_ek,
                initial_device_pop: owner_dev_pop,
                initial_device_is_host: false,
                initial_device_wrap: owner_wrap,
                recovery_wrap: rec_wrap,
                key_commit: hogman_dag::compute_key_commit(&group_id, 1, 1, &gmk),
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    crate::ops::unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: Some(owner_ek_hash),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let state = hogman_dag::AuthorityState::from_genesis(genesis.clone()).unwrap();
        let signed_dir =
            SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &dir_snap).unwrap();
        let mock = Arc::new(Mutex::new(hogman_test_support::pobox_door_mock::MockState {
            entries: vec![(1, genesis)],
            directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
            ..Default::default()
        }));
        let (registry_url, server) =
            hogman_test_support::pobox_door_mock::spawn_mock_registry(Arc::clone(&mock)).await;

        let mut rec = crate::state::PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "farm".to_owned(),
            crate::cli::DEFAULT_PEN_APEX.to_owned(),
            sk_owner_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            registry_url.clone(),
            vec![Url::parse("https://relay.example").unwrap()],
            Some(dir_snap),
        );
        rec.owner_signed_relay_urls = vec![Url::parse("https://relay.example").unwrap()];
        rec.directory_seq = 1;
        rec.record_verified_authority_head(&state);
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();
        crate::ops::store_owner_secret_key(&kc, group_id, &sk_owner).unwrap();
        crate::ops::store_owner_kem_keypair(&kc, group_id, &owner_kp).unwrap();
        crate::ops::store_pen_gmk(&kc, group_id, &gmk).unwrap();
        crate::ops::store_device_hybrid_kem(&kc, group_id, &owner_dev_kem).unwrap();

        let _ = compute_key_commit;
        LocalPenFixture {
            owner_dir,
            sk_owner,
            registry_url,
            mock,
            _server: server,
        }
    }

    #[tokio::test]
    async fn approve_streams_past_max_drops_without_closing_and_acks_stale_or_invalid_drops() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(2),
            false,
            &mut open_io,
        )
        .await
        .unwrap();
        let door_hex = hex::encode(opened.door_id);

        let j1_dir = LocalTestDir::new("j1");
        let mut j1_store = ClientStore::open(j1_dir.path().to_path_buf()).unwrap();
        let j1_kc = open_device_keychains(j1_dir.path()).unwrap();
        let k1 = submit_pobox_knock(
            &mut j1_store,
            &j1_kc,
            &client,
            &opened.door_key,
            "bob",
            "bob-box",
            false,
            true,
        )
        .await
        .unwrap();

        let j2_dir = LocalTestDir::new("j2");
        let mut j2_store = ClientStore::open(j2_dir.path().to_path_buf()).unwrap();
        let j2_kc = open_device_keychains(j2_dir.path()).unwrap();
        let _k2 = submit_pobox_knock(
            &mut j2_store,
            &j2_kc,
            &client,
            &opened.door_key,
            "mallory",
            "mal-box",
            false,
            true,
        )
        .await
        .unwrap();

        // Buffer is full (2/2): first run approves bob (`y`), skips mallory (`n`).
        // Bob's drop is acked so buffer drops to 1/2, and the door stays open.
        let mut app_io1 = ScriptedIo::new(&["y", "n"]);
        let count1 = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut app_io1,
        )
        .await
        .unwrap();
        assert_eq!(count1, 1);
        assert!(
            app_io1
                .prompts
                .contains(&format!("Verify code: {}", k1.sas))
        );
        assert!(app_io1.output.contains("Approved 'bob'"));
        assert!(app_io1.prompts.contains("Skipped join request"));
        let kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_some());
        assert_eq!(
            fx.mock
                .lock()
                .unwrap()
                .doors
                .get(&door_hex)
                .unwrap()
                .1
                .len(),
            1
        );

        // Submit 3rd drop (carol) into the freed slot (2/2 pending).
        let j3_dir = LocalTestDir::new("j3");
        let mut j3_store = ClientStore::open(j3_dir.path().to_path_buf()).unwrap();
        let j3_kc = open_device_keychains(j3_dir.path()).unwrap();
        let k3 = submit_pobox_knock(
            &mut j3_store,
            &j3_kc,
            &client,
            &opened.door_key,
            "carol",
            "carol-box",
            false,
            true,
        )
        .await
        .unwrap();

        // Re-run: mallory skipped (`n`), carol approved (`yes`) -> carol acked, multi-drop door
        // MUST NOT auto-close!
        let mut app_io2 = ScriptedIo::new(&["n", "yes"]);
        let count2 = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut app_io2,
        )
        .await
        .unwrap();
        assert_eq!(count2, 1);
        assert!(
            app_io2
                .prompts
                .contains(&format!("Verify code: {}", k3.sas))
        );
        assert!(app_io2.output.contains("Approved 'carol'"));
        assert!(!app_io2.output.contains("Approved 'bob'"));
        assert!(
            load_door_secret(&kc, &opened.door_id).unwrap().is_some(),
            "multi-device door (max_drops=2) must NOT auto-close"
        );
        assert!(fx.mock.lock().unwrap().close_calls.is_empty());

        // Submit 4th drop (dave) proving > max_drops (2) can stream through the same door!
        let j4_dir = LocalTestDir::new("j4");
        let mut j4_store = ClientStore::open(j4_dir.path().to_path_buf()).unwrap();
        let j4_kc = open_device_keychains(j4_dir.path()).unwrap();
        let _k4 = submit_pobox_knock(
            &mut j4_store,
            &j4_kc,
            &client,
            &opened.door_key,
            "dave",
            "dave-box",
            false,
            true,
        )
        .await
        .unwrap();
        let mut app_io3 = ScriptedIo::new(&["n", "y"]);
        let count3 = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut app_io3,
        )
        .await
        .unwrap();
        assert_eq!(count3, 1);
        assert!(app_io3.output.contains("Approved 'dave'"));
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_some());

        // Inject an invalid raw drop alongside mallory -> run_pobox_approve acks the invalid drop.
        let invalid_raw = b"corrupt-drop-payload".to_vec();
        let invalid_id = hogman_dag::pobox::compute_door_drop_id(&invalid_raw);
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get_mut(&door_hex)
            .unwrap()
            .1
            .push(invalid_raw);
        let mut app_io4 = ScriptedIo::new(&["n"]);
        let count4 = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut app_io4,
        )
        .await
        .unwrap();
        assert_eq!(count4, 0);
        assert!(
            fx.mock
                .lock()
                .unwrap()
                .acked_door_drops
                .contains(&invalid_id)
        );
        assert_eq!(
            fx.mock
                .lock()
                .unwrap()
                .doors
                .get(&door_hex)
                .unwrap()
                .1
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn single_use_door_prints_single_use_and_auto_closes_on_approval() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            Some(1),
            false,
            &mut open_io,
        )
        .await
        .unwrap();
        assert_eq!(opened.max_drops, 1);
        assert!(
            open_io.output.contains("auto-closes in 10m, single-use"),
            "unexpected open output: {}",
            open_io.output
        );

        let j_dir = LocalTestDir::new("single-use-j");
        let mut j_store = ClientStore::open(j_dir.path().to_path_buf()).unwrap();
        let j_kc = open_device_keychains(j_dir.path()).unwrap();
        let _k = submit_pobox_knock(
            &mut j_store,
            &j_kc,
            &client,
            &opened.door_key,
            "erin",
            "erin-box",
            false,
            true,
        )
        .await
        .unwrap();

        fx.mock.lock().unwrap().event_log.clear();
        fx.mock.lock().unwrap().acked_door_drops.clear();
        let mut app_io = ScriptedIo::new(&["y"]);
        let count = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut app_io,
        )
        .await
        .unwrap();
        assert_eq!(count, 1);
        let kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_none());
        let st = fx.mock.lock().unwrap();
        assert_eq!(st.close_calls, vec![hex::encode(opened.door_id)]);
        assert!(
            st.acked_door_drops.is_empty() && !st.event_log.contains(&"ack_door_drops"),
            "single-use max_drops=1 approval must close door directly without calling POST /drops/ack first: {:?}",
            st.event_log
        );
        assert_eq!(
            st.event_log,
            vec!["append_entry", "put_directory", "close_door"]
        );
    }

    #[tokio::test]
    async fn approve_owner_handle_collision_warns_requires_confirm_and_forces_non_host() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        let j_dir = LocalTestDir::new("owner-collision");
        let mut j_store = ClientStore::open(j_dir.path().to_path_buf()).unwrap();
        let j_kc = open_device_keychains(j_dir.path()).unwrap();
        let k = submit_pobox_knock(
            &mut j_store,
            &j_kc,
            &client,
            &opened.door_key,
            "owner",
            "owner-laptop",
            true, // requests SERVER role!
            true,
        )
        .await
        .unwrap();

        // Wrong OWNER-HANDLE confirmation skips drop.
        let mut io_skip = ScriptedIo::new(&["y", "nope"]);
        let skipped = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            None,
            false,
            &mut io_skip,
        )
        .await
        .unwrap();
        assert_eq!(skipped, 0);
        assert!(io_skip.prompts.contains(&format!("Verify code: {}", k.sas)));
        assert!(io_skip.prompts.contains("WARNING"));
        assert!(io_skip.prompts.contains("OWNER-HANDLE"));
        assert!(!io_skip.prompts.contains("Type SERVER"));

        // Exact OWNER-HANDLE approves with is_host == false (SERVER prompt never shown).
        let mut io_ok = ScriptedIo::new(&["y", "OWNER-HANDLE"]);
        let ok = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            None,
            false,
            &mut io_ok,
        )
        .await
        .unwrap();
        assert_eq!(ok, 1);
        assert!(!io_ok.prompts.contains("Type SERVER"));
        let approved: serde_json::Value = serde_json::from_str(&io_ok.output).unwrap();
        assert_eq!(approved["is_host"], false);
        assert_eq!(approved["handle"], "owner");
        assert_eq!(approved["sas"], k.sas);
    }

    #[tokio::test]
    async fn close_pobox_door_wipes_local_secret_and_closes_remote() {
        let fx = setup_local_pen_fixture().await;
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();
        let door_hex = hex::encode(opened.door_id);
        let kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_some());

        let mut close_io = ScriptedIo::new(&[]);
        let closed = run_pobox_close(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            false,
            Some(&door_hex),
            &mut close_io,
        )
        .await
        .unwrap();
        assert!(closed);
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_none());
        assert!(fx.mock.lock().unwrap().close_calls.contains(&door_hex));
        let v: serde_json::Value = serde_json::from_str(&close_io.output).unwrap();
        assert_eq!(v["closed"], true);
        assert_eq!(v["door_id"], door_hex);

        // Sanity: sk_owner still untouched.
        assert_eq!(fx.sk_owner.public_key(), fx.sk_owner.public_key());
    }

    #[tokio::test]
    async fn knock_json_emits_sas_to_stderr_before_polling_and_supports_no_wait() {
        let fx = setup_local_pen_fixture().await;
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        fx.mock.lock().unwrap().probe_calls = 0;
        let joiner_dir = LocalTestDir::new("json-nowait");
        let mut knock_io = ScriptedIo::new(&[&format!("  {}  \n", &*opened.door_key)]);
        let (submitted, outcome) = run_pobox_knock(
            joiner_dir.path(),
            true,
            true,
            None,
            true, // --stdin
            Some("dave"),
            Some("dave-box"),
            false,
            true,  // --no-wait
            false, // auto_service_enabled
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut knock_io,
        )
        .await
        .unwrap();
        assert_eq!(outcome, KnockWaitOutcome::TimedOut);
        assert!(
            knock_io
                .prompts
                .contains(&format!("Verification code: {}\n", submitted.sas))
        );
        let parsed: serde_json::Value = serde_json::from_str(&knock_io.output).unwrap();
        assert_eq!(parsed["outcome"], "waiting_for_approval");
        assert_eq!(parsed["sas"], submitted.sas);
        assert_eq!(parsed["device_pubkey"], submitted.device_pubkey.to_hex());
        // With --no-wait, probe_pen_exists must never have been called.
        assert_eq!(fx.mock.lock().unwrap().probe_calls, 0);
    }

    #[tokio::test]
    async fn approve_backfill_refusal_skips_instead_of_aborting_remaining_drops() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        // First joiner ("alice") knocks, then gets added to Layer-0 ONLY (with a colliding
        // handle already owned by another active device) so backfill fails closed.
        let j1_dir = LocalTestDir::new("bf-j1");
        let mut j1_store = ClientStore::open(j1_dir.path().to_path_buf()).unwrap();
        let j1_kc = open_device_keychains(j1_dir.path()).unwrap();
        let k1 = submit_pobox_knock(
            &mut j1_store,
            &j1_kc,
            &client,
            &opened.door_key,
            "alice",
            "alice-bad",
            false,
            true,
        )
        .await
        .unwrap();

        // Add k1's device to Layer-0 without adding it to directory snapshot, and add a
        // separate active member claiming "alice" so backfill hits handle collision refusal.
        let mut owner_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
        let owner_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        let gid = owner_store.list_pens()[0].group_id;
        let gmk = crate::ops::load_pen_gmk(&owner_kc, gid).unwrap().unwrap();
        let mut state = owner_store.load_pen_authority_log(&gid).unwrap().unwrap();

        let alice_real_sk = hogman_dag::Ed25519SecretKey::generate().unwrap();
        let alice_real_kp = hogman_dag::HybridKemKeyPair::generate().unwrap();
        let alice_real_ek = alice_real_kp.public_key().unwrap();
        let alice_real_pop =
            hogman_dag::sign_device_pop(&alice_real_sk, &gid, &alice_real_ek).unwrap();
        let alice_real_wrap = hogman_dag::wrap_gmk(
            &gmk,
            &alice_real_ek,
            &gid,
            1,
            1,
            &alice_real_sk.public_key(),
        )
        .unwrap();
        let add_real = hogman_dag::UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: hogman_dag::SigAlg::Ed25519,
            wrap_alg: Some(alice_real_wrap.wrap_alg),
            op: hogman_dag::LogOp::AddDevice(Box::new(hogman_dag::AddDeviceOp {
                device_pubkey: alice_real_sk.public_key(),
                device_key_alg: hogman_dag::SigAlg::Ed25519,
                device_ek: alice_real_ek,
                device_pop: alice_real_pop,
                is_host: false,
                device_wrap: alice_real_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        state.apply_entry(add_real.clone(), None).unwrap();

        // Add k1's device to Layer-0 ONLY (missing from directory).
        let batch = fetch_and_verify_door_drops(&owner_kc, &client, &fx.sk_owner, &opened.door_id)
            .await
            .unwrap();
        let drop1 = &batch.drops[0];
        let k1_wrap =
            hogman_dag::wrap_gmk(&gmk, &drop1.knock.ek_device, &gid, 1, 1, &k1.device_pubkey)
                .unwrap();
        let add_k1 = hogman_dag::UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: hogman_dag::SigAlg::Ed25519,
            wrap_alg: Some(k1_wrap.wrap_alg),
            op: hogman_dag::LogOp::AddDevice(Box::new(hogman_dag::AddDeviceOp {
                device_pubkey: k1.device_pubkey,
                device_key_alg: hogman_dag::SigAlg::Ed25519,
                device_ek: drop1.knock.ek_device.clone(),
                device_pop: drop1.knock.device_pop,
                is_host: false,
                device_wrap: k1_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        state.apply_entry(add_k1.clone(), None).unwrap();
        owner_store.save_pen_authority_log(&state).unwrap();

        let mut dir_snap = owner_store.list_pens()[0].directory.clone().unwrap();
        dir_snap.members.insert(
            alice_real_sk.public_key(),
            hogman_dag::MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-real".to_owned(),
                member_id: None,
            },
        );
        let signed_dir =
            hogman_dag::SignedDirectorySnapshot::sign(&fx.sk_owner, gid, 1, 1, 2, &gmk, &dir_snap)
                .unwrap();
        {
            let mut m = fx.mock.lock().unwrap();
            m.entries.push((add_real.body.seq, add_real));
            m.entries.push((add_k1.body.seq, add_k1));
            m.directory_cbor = Some(signed_dir.to_canonical_cbor().unwrap());
        }

        // Second joiner ("carol") knocks behind the broken drop.
        let j2_dir = LocalTestDir::new("bf-j2");
        let mut j2_store = ClientStore::open(j2_dir.path().to_path_buf()).unwrap();
        let j2_kc = open_device_keychains(j2_dir.path()).unwrap();
        let k2 = submit_pobox_knock(
            &mut j2_store,
            &j2_kc,
            &client,
            &opened.door_key,
            "carol",
            "carol-box",
            false,
            true,
        )
        .await
        .unwrap();

        let mut app_io = ScriptedIo::new(&["y"]);
        let approved = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut app_io,
        )
        .await
        .unwrap();
        assert!(app_io.prompts.contains(&format!("Verify code: {}", k2.sas)));
        assert_eq!(approved, 1);
        assert!(app_io.prompts.contains("skipping directory backfill"));
        assert!(app_io.output.contains("Approved 'carol'"));
    }

    #[tokio::test]
    async fn approve_owner_handle_crash_backfill_recovers_after_fresh_confirmation() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        // Owner's new laptop knocks under handle "owner" (wants_host=false).
        let j_dir = LocalTestDir::new("owner-crash-bf");
        let mut j_store = ClientStore::open(j_dir.path().to_path_buf()).unwrap();
        let j_kc = open_device_keychains(j_dir.path()).unwrap();
        let k = submit_pobox_knock(
            &mut j_store,
            &j_kc,
            &client,
            &opened.door_key,
            "owner",
            "owner-laptop",
            false,
            true,
        )
        .await
        .unwrap();

        // Simulate crash between AddDevice and PUT /directory.
        let mut owner_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
        let owner_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        let gid = owner_store.list_pens()[0].group_id;
        let gmk = crate::ops::load_pen_gmk(&owner_kc, gid).unwrap().unwrap();
        let mut state = owner_store.load_pen_authority_log(&gid).unwrap().unwrap();
        let batch = fetch_and_verify_door_drops(&owner_kc, &client, &fx.sk_owner, &opened.door_id)
            .await
            .unwrap();
        let drop = &batch.drops[0];
        let wrap = hogman_dag::wrap_gmk(&gmk, &drop.knock.ek_device, &gid, 1, 1, &k.device_pubkey)
            .unwrap();
        let add_entry = hogman_dag::UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: hogman_dag::SigAlg::Ed25519,
            wrap_alg: Some(wrap.wrap_alg),
            op: hogman_dag::LogOp::AddDevice(Box::new(hogman_dag::AddDeviceOp {
                device_pubkey: k.device_pubkey,
                device_key_alg: hogman_dag::SigAlg::Ed25519,
                device_ek: drop.knock.ek_device.clone(),
                device_pop: drop.knock.device_pop,
                is_host: false,
                device_wrap: wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        state.apply_entry(add_entry.clone(), None).unwrap();
        owner_store.save_pen_authority_log(&state).unwrap();
        fx.mock
            .lock()
            .unwrap()
            .entries
            .push((add_entry.body.seq, add_entry));

        // Mismatched confirmation skips without inserting.
        let mut io_skip = ScriptedIo::new(&["nope"]);
        let count_skip = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut io_skip,
        )
        .await
        .unwrap();
        assert_eq!(count_skip, 0);
        assert!(io_skip.prompts.contains("OWNER-HANDLE"));
        assert!(io_skip.prompts.contains("skipping backfill"));

        // Fresh OWNER-HANDLE confirmation completes backfill cleanly.
        let mut io_ok = ScriptedIo::new(&["OWNER-HANDLE"]);
        let count_ok = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut io_ok,
        )
        .await
        .unwrap();
        assert_eq!(count_ok, 0);
        assert!(
            io_ok
                .output
                .contains("Backfilled directory entry for 'owner'")
        );

        // Verify directory now contains the device.
        let mut owner_store2 = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
        let state2 = owner_store2.load_pen_authority_log(&gid).unwrap().unwrap();
        let hydrated = load_or_hydrate_directory(
            &owner_store2,
            &owner_kc,
            &state2,
            Some(&client),
            &fx.sk_owner,
        )
        .await
        .unwrap();
        let profile = hydrated.snapshot.members.get(&k.device_pubkey).unwrap();
        assert_eq!(profile.handle, "owner");
        assert_eq!(profile.device_name, "owner-laptop");
    }

    async fn add_extra_pen_to_fixture(
        state_dir: &std::path::Path,
        slug: &str,
    ) -> (
        std::sync::Arc<std::sync::Mutex<hogman_test_support::pobox_door_mock::MockState>>,
        tokio::task::JoinHandle<()>,
    ) {
        use hogman_dag::{
            CanonicalCbor, DirectorySnapshot, GeneratedRecoveryBundle, Gmk, LogOp, MemberProfile,
            PROTOCOL_VERSION, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
            compute_owner_ek_hash, encrypt_directory, sign_genesis_freshness_attestation,
            sign_pen_slug_binding, wrap_gmk,
        };
        use std::sync::{Arc, Mutex};

        let mut store = ClientStore::open(state_dir.to_path_buf()).unwrap();
        let kc = open_device_keychains(state_dir).unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_kp = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kp.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let master = load_or_init_master_seed(&kc).unwrap();
        let sk_owner_dev = derive_pen_transport_key(&master, &group_id);
        let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
        let owner_dev_ek = owner_dev_kem.public_key().unwrap();
        let owner_dev_pop = sign_device_pop(&sk_owner_dev, &group_id, &owner_dev_ek).unwrap();
        let owner_wrap = wrap_gmk(
            &gmk,
            &owner_dev_ek,
            &group_id,
            1,
            1,
            &sk_owner_dev.public_key(),
        )
        .unwrap();
        let rec_wrap = wrap_gmk(&gmk, &rb.ek_recovery, &group_id, 1, 1, &rb.pk_recovery).unwrap();
        let mut dir_snap = DirectorySnapshot {
            pen_name: slug.to_owned(),
            pen_slug: slug.to_owned(),
            owner_ek: Some(owner_ek),
            allowed_relay_urls: vec!["https://relay.example".to_owned()],
            pen_slug_binding: Some(sign_pen_slug_binding(&sk_owner, group_id, 1, slug).unwrap()),
            ..Default::default()
        };
        dir_snap.members.insert(
            sk_owner_dev.public_key(),
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-box".to_owned(),
                member_id: None,
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap).unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(owner_wrap.wrap_alg),
            op: LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery,
                enc_dk_recovery: rb.enc_dk_recovery,
                initial_device_pubkey: sk_owner_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_dev_ek,
                initial_device_pop: owner_dev_pop,
                initial_device_is_host: false,
                initial_device_wrap: owner_wrap,
                recovery_wrap: rec_wrap,
                key_commit: hogman_dag::compute_key_commit(&group_id, 1, 1, &gmk),
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    group_id,
                    unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: Some(owner_ek_hash),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let state = hogman_dag::AuthorityState::from_genesis(genesis.clone()).unwrap();
        let signed_dir =
            SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &dir_snap).unwrap();
        let mock = Arc::new(Mutex::new(hogman_test_support::pobox_door_mock::MockState {
            entries: vec![(1, genesis)],
            directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
            ..Default::default()
        }));
        let (registry_url, server) =
            hogman_test_support::pobox_door_mock::spawn_mock_registry(Arc::clone(&mock)).await;

        let mut rec = crate::state::PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            slug.to_owned(),
            crate::cli::DEFAULT_PEN_APEX.to_owned(),
            sk_owner_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            registry_url,
            vec![Url::parse("https://relay.example").unwrap()],
            Some(dir_snap),
        );
        rec.owner_signed_relay_urls = vec![Url::parse("https://relay.example").unwrap()];
        rec.directory_seq = 1;
        rec.record_verified_authority_head(&state);
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();
        crate::ops::store_owner_secret_key(&kc, group_id, &sk_owner).unwrap();
        crate::ops::store_owner_kem_keypair(&kc, group_id, &owner_kp).unwrap();
        crate::ops::store_pen_gmk(&kc, group_id, &gmk).unwrap();
        crate::ops::store_device_hybrid_kem(&kc, group_id, &owner_dev_kem).unwrap();
        (mock, server)
    }

    #[tokio::test]
    async fn open_defaults_to_1h_enforces_single_door_per_pen_and_reopens_after_close_or_expiry() {
        let fx = setup_local_pen_fixture().await;
        let before = unix_now_secs();
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            false,
            &mut open_io,
        )
        .await
        .unwrap();
        assert!(
            opened.expires_at_unix >= before + 3_590 && opened.expires_at_unix <= before + 3_620,
            "default TTL must be 1h (3600s)"
        );
        assert_eq!(opened.max_drops, 100);
        assert!(
            open_io
                .output
                .contains("auto-closes in 1h, up to 100 pending")
        );
        assert!(open_io.output.contains("hogman close"));

        // Second open on same pen while first door is live MUST fail cleanly.
        let mut dup_io = ScriptedIo::new(&[]);
        let err = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            false,
            &mut dup_io,
        )
        .await
        .expect_err("duplicate open must be rejected while door is live");
        assert!(err.to_string().contains("already has an open door"));

        // If the remote door vanished (expired/closed remotely), open sweeps stale local secret
        // and opens a fresh door cleanly.
        fx.mock.lock().unwrap().doors.clear();
        let mut reopen_io = ScriptedIo::new(&[]);
        let reopened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            false,
            &mut reopen_io,
        )
        .await
        .unwrap();
        assert_ne!(reopened.door_id, opened.door_id);

        // Bare `hogman close` with 1 open pen closes it with zero args.
        let mut bare_close_io = ScriptedIo::new(&[]);
        let closed = run_pobox_close(
            fx.owner_dir.path(),
            true,
            false,
            None,
            false,
            None,
            &mut bare_close_io,
        )
        .await
        .unwrap();
        assert!(closed);
        assert!(bare_close_io.output.contains("Closed door for pen 'farm'"));
        assert!(fx.mock.lock().unwrap().doors.is_empty());
    }

    #[tokio::test]
    async fn bare_close_with_multiple_open_pens_prompts_interactively_and_fails_closed_otherwise() {
        let fx = setup_local_pen_fixture().await;
        let (mock_alpha, srv_alpha) = add_extra_pen_to_fixture(fx.owner_dir.path(), "alpha").await;
        let (mock_zebra, srv_zebra) = add_extra_pen_to_fixture(fx.owner_dir.path(), "zebra").await;

        // Open a door on all 3 pens: alpha, farm, zebra.
        for slug in ["alpha", "farm", "zebra"] {
            let mut io = ScriptedIo::new(&[]);
            run_pobox_open(
                fx.owner_dir.path(),
                true,
                false,
                Some(slug),
                Some("1h"),
                None,
                false,
                &mut io,
            )
            .await
            .unwrap();
        }

        // 1. Non-interactive bare `hogman close` fails closed listing all 3 pens.
        let mut non_int = ScriptedIo::new(&[]);
        let err = run_pobox_close(
            fx.owner_dir.path(),
            true,
            false,
            None,
            false,
            None,
            &mut non_int,
        )
        .await
        .expect_err("non-interactive bare close with 3 open pens must fail");
        let msg = err.to_string();
        assert!(msg.contains("alpha") && msg.contains("farm") && msg.contains("zebra"));
        assert!(msg.contains("--pen") && msg.contains("--all"));

        // 2. Interactive Enter cancels cleanly without closing any door.
        let mut cancel_io = ScriptedIo::new_interactive(&["\n"]);
        let closed = run_pobox_close(
            fx.owner_dir.path(),
            true,
            false,
            None,
            false,
            None,
            &mut cancel_io,
        )
        .await
        .unwrap();
        assert!(!closed);
        assert!(cancel_io.prompts.contains("1) alpha"));
        assert!(cancel_io.prompts.contains("2) farm"));
        assert!(cancel_io.prompts.contains("3) zebra"));
        assert!(cancel_io.output.contains("Canceled."));
        assert_eq!(mock_alpha.lock().unwrap().doors.len(), 1);
        assert_eq!(fx.mock.lock().unwrap().doors.len(), 1);
        assert_eq!(mock_zebra.lock().unwrap().doors.len(), 1);

        // 3. Interactive choice "2" closes ONLY `farm`, leaving `alpha` and `zebra` open.
        let mut pick2_io = ScriptedIo::new_interactive(&["2\n"]);
        let closed = run_pobox_close(
            fx.owner_dir.path(),
            true,
            false,
            None,
            false,
            None,
            &mut pick2_io,
        )
        .await
        .unwrap();
        assert!(closed);
        assert!(pick2_io.output.contains("Closed door for pen 'farm'"));
        assert_eq!(mock_alpha.lock().unwrap().doors.len(), 1);
        assert!(fx.mock.lock().unwrap().doors.is_empty());
        assert_eq!(mock_zebra.lock().unwrap().doors.len(), 1);

        // 4. Interactive choice "a" closes BOTH remaining pens (`alpha` and `zebra`).
        let mut all_io = ScriptedIo::new_interactive(&["a\n"]);
        let closed = run_pobox_close(
            fx.owner_dir.path(),
            true,
            false,
            None,
            false,
            None,
            &mut all_io,
        )
        .await
        .unwrap();
        assert!(closed);
        assert!(mock_alpha.lock().unwrap().doors.is_empty());
        assert!(mock_zebra.lock().unwrap().doors.is_empty());

        // 5. Bare `hogman close` with 0 open doors prints "No open doors.".
        let mut empty_io = ScriptedIo::new_interactive(&[]);
        let closed = run_pobox_close(
            fx.owner_dir.path(),
            true,
            false,
            None,
            false,
            None,
            &mut empty_io,
        )
        .await
        .unwrap();
        assert!(!closed);
        assert!(empty_io.output.contains("No open doors."));

        srv_alpha.abort();
        srv_zebra.abort();
    }

    #[tokio::test]
    async fn non_owner_open_defaults_to_add_own_single_use_and_device_add_acks_bad_drops() {
        use hogman_dag::pobox::{
            compute_door_drop_id, parse_door_key, seal_door_drop, verify_door_payload_bytes,
        };
        use hogman_dag::{
            AddDeviceOp, LogOp, MemberProfile, PROTOCOL_VERSION, SignedDirectorySnapshot,
            UnsignedLogEntry, wrap_gmk,
        };

        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

        // Provision an active non-owner member (`alice`) on the same pen.
        let member_dir = LocalTestDir::new("member-dev-add");
        let mut member_store = ClientStore::open(member_dir.path().to_path_buf()).unwrap();
        let member_kc = open_device_keychains(member_dir.path()).unwrap();
        let mut owner_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
        let owner_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        let owner_rec = owner_store.list_pens()[0].clone();
        let gid = owner_rec.group_id;
        let gmk = crate::ops::load_pen_gmk(&owner_kc, gid).unwrap().unwrap();
        let mut state = owner_store.load_pen_authority_log(&gid).unwrap().unwrap();

        let member_seed = load_or_init_master_seed(&member_kc).unwrap();
        let sk_alice = derive_pen_transport_key(&member_seed, &gid);
        let alice_kem = HybridKemKeyPair::generate().unwrap();
        let alice_ek = alice_kem.public_key().unwrap();
        let alice_pop = sign_device_pop(&sk_alice, &gid, &alice_ek).unwrap();
        let alice_wrap = wrap_gmk(&gmk, &alice_ek, &gid, 1, 1, &sk_alice.public_key()).unwrap();
        let add_alice = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(alice_wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk_alice.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: alice_ek,
                device_pop: alice_pop,
                is_host: false,
                device_wrap: alice_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        state.apply_entry(add_alice.clone(), None).unwrap();

        let mut dir_snap = owner_rec.directory.clone().unwrap();
        dir_snap.members.insert(
            sk_alice.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-laptop".to_owned(),
                member_id: None,
            },
        );
        let signed_dir =
            SignedDirectorySnapshot::sign(&fx.sk_owner, gid, 1, 1, 2, &gmk, &dir_snap).unwrap();
        {
            let mut m = fx.mock.lock().unwrap();
            m.entries.push((add_alice.body.seq, add_alice));
            m.directory_cbor = Some(signed_dir.to_canonical_cbor().unwrap());
        }

        let mut member_rec = owner_rec;
        member_rec.device_pubkey = sk_alice.public_key();
        member_rec.directory = Some(dir_snap);
        member_rec.directory_seq = 2;
        member_rec.record_verified_authority_head(&state);
        member_store.upsert_pen(member_rec).unwrap();
        member_store.save_pen_authority_log(&state).unwrap();
        crate::ops::store_pen_gmk(&member_kc, gid, &gmk).unwrap();
        crate::ops::store_device_hybrid_kem(&member_kc, gid, &alice_kem).unwrap();

        // 1. Bare `hogman open` (without `--own-device`) on non-owner MUST fail closed with hint.
        let mut bare_open_io = ScriptedIo::new(&[]);
        let bare_err = run_pobox_open(
            member_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            None,
            false,
            &mut bare_open_io,
        )
        .await
        .expect_err("bare open on non-owner must fail closed");
        assert_eq!(
            bare_err.to_string(),
            "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
        );

        // 2. Explicit `--max-drops 5` with `--own-device` MUST fail closed.
        let mut bad_open_io = ScriptedIo::new(&[]);
        let err = run_pobox_open(
            member_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            Some(5),
            true,
            &mut bad_open_io,
        )
        .await
        .expect_err("non-owner explicit --max-drops 5 on --own-device must fail closed");
        assert!(
            err.to_string()
                .contains("AddOwnDevice doors only support max_drops = 1")
        );

        // 3. Omitting `--max-drops` (`None`) with `--own-device` resolves `AddOwnDevice` with `max_drops = 1`!
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            member_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            None,
            true,
            &mut open_io,
        )
        .await
        .unwrap();
        assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
        assert_eq!(opened.max_drops, 1);
        assert!(open_io.output.contains("single-use"));
        let door_hex = hex::encode(opened.door_id);

        // 4. Inject corrupt drop wedging the 1/1 slot -> non-owner `run_pobox_approve` acks it cleanly!
        let junk = b"tampered-add-own-drop".to_vec();
        let junk_id = compute_door_drop_id(&junk);
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get_mut(&door_hex)
            .unwrap()
            .1
            .push(junk);

        let mut dev_add_io1 = ScriptedIo::new(&[]);
        let fwd1 = run_pobox_approve(
            member_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut dev_add_io1,
        )
        .await
        .unwrap();
        assert_eq!(fwd1, 0);
        assert!(fx.mock.lock().unwrap().acked_door_drops.contains(&junk_id));
        assert!(
            fx.mock
                .lock()
                .unwrap()
                .doors
                .get(&door_hex)
                .unwrap()
                .1
                .is_empty(),
            "corrupt drop on 1/1 AddOwnDevice door must be acked to un-wedge the slot"
        );

        // 5. Inject a validly sealed drop from an already-active device (`sk_alice`) wedging the
        //    1/1 slot -> non-owner `run_pobox_approve` skips & acks it, un-wedging the slot!
        let (parsed_door_id, payload_pin, door_secret) = parse_door_key(&opened.door_key).unwrap();
        let door_cbor = fx
            .mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .0
            .clone();
        let door_payload =
            verify_door_payload_bytes(&door_cbor, &parsed_door_id, &payload_pin).unwrap();
        let active_kem = HybridKemKeyPair::generate().unwrap();
        let active_ek = active_kem.public_key().unwrap();
        let mut active_knock = KnockPayload {
            version: POBOX_VERSION,
            door_id: opened.door_id,
            group_id: gid,
            opener_pubkey: sk_alice.public_key(),
            pk_device: sk_alice.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: active_ek.clone(),
            device_pop: sign_device_pop(&sk_alice, &gid, &active_ek).unwrap(),
            handle: "alice".to_owned(),
            device_name: "dup-active".to_owned(),
            wants_host: false,
            sent_at_unix: unix_now_secs(),
            sig: Ed25519Signature([0u8; 64]),
        };
        active_knock.sign(&sk_alice).unwrap();
        let sealed_active = seal_door_drop(&door_payload, &door_secret, &active_knock)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        let active_id = compute_door_drop_id(&sealed_active);
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get_mut(&door_hex)
            .unwrap()
            .1
            .push(sealed_active);

        let mut dev_add_io2 = ScriptedIo::new(&[]);
        let fwd2 = run_pobox_approve(
            member_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut dev_add_io2,
        )
        .await
        .unwrap();
        assert_eq!(fwd2, 0);
        assert!(
            dev_add_io2
                .prompts
                .contains("Skipping already-active device")
        );
        assert!(
            fx.mock
                .lock()
                .unwrap()
                .acked_door_drops
                .contains(&active_id)
        );
        assert!(
            fx.mock
                .lock()
                .unwrap()
                .doors
                .get(&door_hex)
                .unwrap()
                .1
                .is_empty(),
            "already-active drop on 1/1 AddOwnDevice door must be acked to un-wedge the slot"
        );

        // 6. Real device now knocks cleanly on the un-wedged 1/1 slot and forwards to owner via `hogman approve`!
        let phone_dir = LocalTestDir::new("alice-phone");
        let mut phone_store = ClientStore::open(phone_dir.path().to_path_buf()).unwrap();
        let phone_kc = open_device_keychains(phone_dir.path()).unwrap();
        let phone = submit_pobox_knock(
            &mut phone_store,
            &phone_kc,
            &client,
            &opened.door_key,
            RESERVED_OWN_DEVICE_HANDLE,
            "alice-phone",
            false,
            true,
        )
        .await
        .unwrap();

        // Bare `y` MUST NOT forward on member-side `hogman approve` (requires exact typed 6-digit SAS).
        let mut dev_add_io_bare_y = ScriptedIo::new(&["y"]);
        let fwd_y = run_pobox_approve(
            member_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut dev_add_io_bare_y,
        )
        .await
        .unwrap();
        assert_eq!(fwd_y, 0);
        assert!(
            dev_add_io_bare_y
                .prompts
                .contains("Verification code mismatch; skipping own-device request.")
        );
        assert!(fx.mock.lock().unwrap().owner_envelopes.is_empty());

        let mut dev_add_io3 = ScriptedIo::new(&[phone.sas.as_str()]);
        let fwd3 = run_pobox_approve(
            member_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut dev_add_io3,
        )
        .await
        .unwrap();
        assert_eq!(fwd3, 1);
        assert!(dev_add_io3.prompts.contains(&phone.sas));
        assert!(dev_add_io3.prompts.contains("Handle:      alice"));
        assert!(!dev_add_io3.prompts.contains("Handle:      own-device"));
        assert!(
            dev_add_io3
                .output
                .contains("Forwarded device-add request for 'alice-phone' to the pen owner for approval in pen 'farm'.")
        );
        assert_eq!(fx.mock.lock().unwrap().owner_envelopes.len(), 1);
    }

    #[tokio::test]
    async fn open_show_prints_existing_door_key_human_and_json_without_creating_second_door() {
        let fx = setup_local_pen_fixture().await;

        // 1. `--show` fails cleanly when no door is open.
        let mut empty_io = ScriptedIo::new(&[]);
        let err = run_pobox_open_show(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            &mut empty_io,
        )
        .await
        .expect_err("open --show must fail when no door is open");
        assert!(err.to_string().contains("no open door for pen 'farm'"));

        // 2. Open a door once; duplicate `hogman open` fails and suggests `--show` and `close`.
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            false,
            &mut open_io,
        )
        .await
        .unwrap();
        assert_eq!(fx.mock.lock().unwrap().doors.len(), 1);

        let mut dup_io = ScriptedIo::new(&[]);
        let dup_err = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            false,
            &mut dup_io,
        )
        .await
        .expect_err("duplicate open must fail");
        assert!(
            dup_err
                .to_string()
                .contains("hogman open --show --pen farm")
        );
        assert!(dup_err.to_string().contains("hogman close --pen farm"));

        // 3. `hogman open --show` (human mode) prints exact `hgd1.` key without opening a second door.
        let mut show_human_io = ScriptedIo::new(&[]);
        let shown_human = run_pobox_open_show(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            &mut show_human_io,
        )
        .await
        .unwrap();
        assert_eq!(shown_human.door_id, opened.door_id);
        assert_eq!(*shown_human.door_key, *opened.door_key);
        assert!(show_human_io.output.contains(&*opened.door_key));
        assert!(show_human_io.output.contains("has an open door"));
        assert_eq!(fx.mock.lock().unwrap().doors.len(), 1);

        // 4. `hogman open --show --json` emits matching JSON without creating a second door.
        let mut show_json_io = ScriptedIo::new(&[]);
        let shown_json = run_pobox_open_show(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            &mut show_json_io,
        )
        .await
        .unwrap();
        assert_eq!(shown_json.door_id, opened.door_id);
        let parsed: serde_json::Value = serde_json::from_str(&show_json_io.output).unwrap();
        assert_eq!(parsed["door_id"], hex::encode(opened.door_id));
        assert_eq!(parsed["door_key"], opened.door_key.as_str());
        assert_eq!(parsed["qr_text"], opened.qr_text.as_str());
        assert_eq!(parsed["pen_slug"], "farm");
        assert_eq!(parsed["door_kind"], "join_pen");
        assert_eq!(parsed["max_drops"], 100);
        assert_eq!(fx.mock.lock().unwrap().doors.len(), 1);

        // 5. When the remote door vanished, `--show` wipes stale local secret and fails cleanly.
        fx.mock.lock().unwrap().doors.clear();
        let mut gone_io = ScriptedIo::new(&[]);
        let gone_err =
            run_pobox_open_show(fx.owner_dir.path(), true, false, Some("farm"), &mut gone_io)
                .await
                .expect_err("remotely closed door must fail cleanly");
        assert!(gone_err.to_string().contains("already closed or expired"));
        let store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
        assert!(list_door_index(&store).unwrap().is_empty());
    }

    #[tokio::test]
    async fn step2a_knock_stdin_requires_handle_and_falls_back_to_default_device_name() {
        let fx = setup_local_pen_fixture().await;
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        // 1. `--stdin` without `--handle` fails fast with the exact clear error (never "canceled (EOF)").
        let joiner_err_dir = LocalTestDir::new("stdin-no-handle");
        let mut err_io = ScriptedIo::new(&[opened.door_key.as_str()]);
        let err = run_pobox_knock(
            joiner_err_dir.path(),
            true,
            true,
            None,
            true, // --stdin
            None, // missing --handle
            None,
            false,
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut err_io,
        )
        .await
        .expect_err("knock --stdin without --handle must fail fast");
        assert!(
            err.to_string()
                .contains("--handle is required when using --stdin"),
            "unexpected error: {err}"
        );

        // 2. `--stdin` with `--handle` and omitted `--device-name` falls back to
        //    config.device_name (non-interactive default) without prompting for device name!
        let joiner_ok_dir = LocalTestDir::new("stdin-default-dn");
        let _init_store = ClientStore::open(joiner_ok_dir.path().to_path_buf()).unwrap();
        let cfg = crate::config::HogmanConfig {
            device_name: Some("ci-worker-01".to_owned()),
            ..Default::default()
        };
        crate::config::save_config(joiner_ok_dir.path(), &cfg, true).unwrap();

        let mut ok_io = ScriptedIo::new(&[opened.door_key.as_str()]);
        let (submitted, outcome) = run_pobox_knock(
            joiner_ok_dir.path(),
            true,
            true,
            None,
            true,           // --stdin
            Some("ci-bot"), // --handle
            None,           // --device-name omitted -> falls back to config.device_name!
            false,
            true, // --no-wait
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut ok_io,
        )
        .await
        .unwrap();
        assert_eq!(outcome, KnockWaitOutcome::TimedOut);
        assert!(
            !ok_io.prompts.contains("Device name"),
            "non-interactive knock --stdin must not prompt for device name: {}",
            ok_io.prompts
        );

        // Verify the submitted drop actually carries device_name == "ci-worker-01".
        let owner_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let batch = fetch_and_verify_door_drops(&owner_kc, &client, &fx.sk_owner, &opened.door_id)
            .await
            .unwrap();
        assert_eq!(batch.drops.len(), 1);
        assert_eq!(batch.drops[0].knock.device_name, "ci-worker-01");
        assert_eq!(batch.drops[0].knock.pk_device, submitted.device_pubkey);
    }

    #[tokio::test]
    async fn step2a_approve_non_tty_eof_fails_closed_for_join_pen_and_device_add_requests() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

        // 0. With NO pending items, non-TTY EOF succeeds cleanly with Ok(0).
        let mut empty_io = ScriptedIo::new(&[]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut empty_io,
            )
            .await
            .unwrap(),
            0
        );

        // 1. Loop 1 (`JoinPen` door drop): non-TTY EOF MUST exit non-zero with a clear hint!
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        let alice_dir = LocalTestDir::new("eof-alice");
        let mut alice_store = ClientStore::open(alice_dir.path().to_path_buf()).unwrap();
        let alice_kc = open_device_keychains(alice_dir.path()).unwrap();
        let _k1 = submit_pobox_knock(
            &mut alice_store,
            &alice_kc,
            &client,
            &opened.door_key,
            "alice",
            "alice-laptop",
            false,
            true,
        )
        .await
        .unwrap();

        let mut eof_loop1_io = ScriptedIo::new(&[]);
        let loop1_err = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut eof_loop1_io,
        )
        .await
        .expect_err("approve on non-TTY EOF with pending JoinPen drop must return Err");
        assert!(
            loop1_err.to_string().contains("EOF")
                && loop1_err.to_string().contains("hogman approve"),
            "unexpected Loop 1 EOF error: {loop1_err}"
        );

        // Approve alice cleanly so she can open an AddOwnDevice door and forward a DeviceAddRequest.
        let mut approve_alice_io = ScriptedIo::new(&["y"]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut approve_alice_io,
            )
            .await
            .unwrap(),
            1
        );

        // Sync alice's state so she can open an AddOwnDevice door.
        let mut alice_store = ClientStore::open(alice_dir.path().to_path_buf()).unwrap();
        let alice_kc = open_device_keychains(alice_dir.path()).unwrap();
        crate::ops::sync_pen_once(&mut alice_store, &alice_kc, "farm", None, false, true)
            .await
            .unwrap();
        let mut alice_open_io = ScriptedIo::new(&[]);
        let own_door = run_pobox_open(
            alice_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            None,
            true,
            &mut alice_open_io,
        )
        .await
        .unwrap();

        let phone_dir = LocalTestDir::new("eof-alice-phone");
        let mut phone_store = ClientStore::open(phone_dir.path().to_path_buf()).unwrap();
        let phone_kc = open_device_keychains(phone_dir.path()).unwrap();
        let phone_knock = submit_pobox_knock(
            &mut phone_store,
            &phone_kc,
            &client,
            &own_door.door_key,
            RESERVED_OWN_DEVICE_HANDLE,
            "alice-phone",
            false,
            true,
        )
        .await
        .unwrap();

        // Member non-TTY EOF with pending AddOwnDevice drop MUST fail closed!
        let mut eof_member_io = ScriptedIo::new(&[]);
        let member_eof_err = run_pobox_approve(
            alice_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut eof_member_io,
        )
        .await
        .expect_err("non-owner approve on non-TTY EOF with pending AddOwnDevice drop must fail closed");
        assert!(
            member_eof_err.to_string().contains("EOF")
                && member_eof_err.to_string().contains("hogman approve"),
            "unexpected member EOF error: {member_eof_err}"
        );

        let mut dev_add_io = ScriptedIo::new(&[phone_knock.sas.as_str()]);
        assert_eq!(
            run_pobox_approve(
                alice_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut dev_add_io,
            )
            .await
            .unwrap(),
            1
        );

        // 2. Loop 2 (`DeviceAddRequest`): non-TTY EOF MUST exit non-zero with a clear hint!
        let mut eof_loop2_io = ScriptedIo::new(&[]);
        let loop2_err = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut eof_loop2_io,
        )
        .await
        .expect_err("approve on non-TTY EOF with pending DeviceAddRequest must return Err");
        assert!(
            loop2_err.to_string().contains("EOF")
                && loop2_err.to_string().contains("device-add")
                && loop2_err.to_string().contains("hogman approve"),
            "unexpected Loop 2 EOF error: {loop2_err}"
        );
    }

    #[tokio::test]
    async fn open_and_open_show_emit_role_accurate_handoff_for_join_pen_and_add_own_device() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

        // 1. Owner (`DoorKind::JoinPen`): `open` and `open --show` print explicit handoff with `hogman approve`.
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();
        assert!(
            open_io
                .output
                .contains("Pen 'farm' is now open to join requests (auto-closes in 10m, up to 5 pending)."),
            "open output:\n{}",
            open_io.output
        );
        assert!(
            open_io
                .output
                .contains("Send this door key to the person/device joining:\n\n  "),
            "open output:\n{}",
            open_io.output
        );
        assert!(open_io.output.contains(&*opened.door_key));
        assert!(
            open_io.output.contains(
                "They run: hogman knock (paste the key at the prompt, then send you their 6-digit verify code)"
            ),
            "open output:\n{}",
            open_io.output
        );
        assert!(
            open_io.output.contains(
                "You run:  hogman approve (or press 'a' in hogman vt100) to match the 6-digit code"
            ),
            "open output:\n{}",
            open_io.output
        );
        assert!(open_io.output.contains("Close:    hogman close"));

        let mut show_io = ScriptedIo::new(&[]);
        run_pobox_open_show(fx.owner_dir.path(), true, false, Some("farm"), &mut show_io)
            .await
            .unwrap();
        assert!(
            show_io
                .output
                .contains("Pen 'farm' has an open door for join requests"),
            "open --show output:\n{}",
            show_io.output
        );
        assert!(
            show_io.output.contains(
                "You run:  hogman approve (or press 'a' in hogman vt100) to match the 6-digit code"
            ),
            "open --show output:\n{}",
            show_io.output
        );

        // 2. Non-owner member (`hogman open --own-device`): emits uniform own-device handoff
        //    directing to `hogman knock --stdin` and `hogman approve --pen farm`.
        let member_dir = LocalTestDir::new("handoff-member");
        let mut m_store = ClientStore::open(member_dir.path().to_path_buf()).unwrap();
        let m_kc = open_device_keychains(member_dir.path()).unwrap();
        submit_pobox_knock(
            &mut m_store,
            &m_kc,
            &client,
            &opened.door_key,
            "alice",
            "alice-box",
            false,
            true,
        )
        .await
        .unwrap();
        let mut approve_io = ScriptedIo::new(&["y"]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut approve_io,
            )
            .await
            .unwrap(),
            1
        );
        crate::ops::sync_pen_once(&mut m_store, &m_kc, "farm", None, false, true)
            .await
            .unwrap();

        let mut m_open_io = ScriptedIo::new(&[]);
        let m_opened = run_pobox_open(
            member_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            None,
            true,
            &mut m_open_io,
        )
        .await
        .unwrap();
        assert_eq!(m_opened.door_kind, DoorKind::AddOwnDevice);
        assert!(
            m_open_io
                .output
                .contains("Own-device door opened for pen 'farm' (single-use, auto-closes in 10m)."),
            "member open output:\n{}",
            m_open_io.output
        );
        assert!(
            m_open_io.output.contains(
                "On your other device:  hogman knock --stdin  (paste key; no handle needed)"
            ),
            "member open output:\n{}",
            m_open_io.output
        );
        assert!(
            m_open_io.output.contains(
                "Back on this device:   hogman approve --pen farm  (verifies code & sends request to pen owner)"
            ),
            "member open output:\n{}",
            m_open_io.output
        );
        assert!(!m_open_io.output.contains("hogman device add"));
        assert!(!m_open_io.output.contains("hogman server enable"));

        let mut m_show_io = ScriptedIo::new(&[]);
        run_pobox_open_show(member_dir.path(), true, false, Some("farm"), &mut m_show_io)
            .await
            .unwrap();
        assert!(
            m_show_io
                .output
                .contains("Own-device door open for pen 'farm' (single-use,"),
            "member open --show output:\n{}",
            m_show_io.output
        );
        assert!(
            m_show_io.output.contains(
                "Back on this device:   hogman approve --pen farm  (verifies code & sends request to pen owner)"
            ),
            "member open --show output:\n{}",
            m_show_io.output
        );
        assert!(!m_show_io.output.contains("hogman device add"));
        assert!(!m_show_io.output.contains("hogman server enable"));
    }

    #[tokio::test]
    async fn approve_zero_pending_prints_contextual_hint_and_keeps_json_clean() {
        let fx = setup_local_pen_fixture().await;

        // 1. No open join door, human mode: suggests `hogman open`.
        let mut no_door_io = ScriptedIo::new(&[]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut no_door_io,
            )
            .await
            .unwrap(),
            0
        );
        assert_eq!(
            no_door_io.output,
            "No pending join requests for pen 'farm'.\nRun 'hogman open' to open a door.\n"
        );

        // 2. No open join door, `--json`: emits zero non-JSON prose.
        let mut no_door_json_io = ScriptedIo::new(&[]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                true,
                Some("farm"),
                None,
                false,
                &mut no_door_json_io,
            )
            .await
            .unwrap(),
            0
        );
        assert!(
            no_door_json_io.output.is_empty(),
            "approve --json with 0 pending must emit no prose: {:?}",
            no_door_json_io.output
        );

        // 3. Open join door with 0 drops, human mode: suggests `hogman open --show`.
        let mut open_io = ScriptedIo::new(&[]);
        let _opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        let mut with_door_io = ScriptedIo::new(&[]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut with_door_io,
            )
            .await
            .unwrap(),
            0
        );
        assert_eq!(
            with_door_io.output,
            "No pending join requests for pen 'farm'.\nRun 'hogman open --show' to view your active door key.\n"
        );

        // 4. Open join door with 0 drops, `--json`: stays clean.
        let mut with_door_json_io = ScriptedIo::new(&[]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                true,
                Some("farm"),
                None,
                false,
                &mut with_door_json_io,
            )
            .await
            .unwrap(),
            0
        );
        assert!(with_door_json_io.output.is_empty());
    }

    #[test]
    fn knock_approved_next_steps_handles_single_and_multi_pen_extension_hint() {
        let single = format_knock_approved_next_steps("myfarm", 1, false);
        assert!(!single.contains('\x1b'));
        assert!(single.contains("Next steps:"));
        assert!(single.contains("toggle 'myfarm' ON"));
        assert!(!single.contains("new pens start OFF by default in the extension"));
        assert!(single.contains("hogman vt100"));
        assert!(single.contains("hogman share list --pen myfarm"));

        let multi = format_knock_approved_next_steps("secondpen", 2, false);
        assert!(multi.contains("toggle 'secondpen' ON"));
        assert!(multi.contains(" (new pens start OFF by default in the extension)"));
        assert!(multi.contains("hogman share list --pen secondpen"));

        let hostile = format_knock_approved_next_steps("pen\x1b[31m", 1, false);
        assert!(!hostile.contains('\x1b'));
        assert!(hostile.contains("\\u{1b}"));
    }

    #[tokio::test]
    async fn knock_positional_door_key_prints_compact_tip_without_proc_jargon() {
        let fx = setup_local_pen_fixture().await;
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        let joiner_dir = LocalTestDir::new("argv-tip");
        let mut knock_io = ScriptedIo::new(&[]);
        let _ = run_pobox_knock(
            joiner_dir.path(),
            true,
            false,
            Some(&opened.door_key),
            false,
            Some("alice"),
            Some("alice-laptop"),
            false,
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut knock_io,
        )
        .await
        .unwrap();

        assert_eq!(
            knock_io.prompts,
            "Tip: run 'hogman knock' without the key (or --stdin) to avoid shell history.\n"
        );
        assert!(!knock_io.prompts.contains("/proc"));
        assert!(!knock_io.prompts.contains("cmdline"));
        assert!(!knock_io.prompts.contains("Warning:"));
    }

    #[tokio::test]
    async fn knock_reuses_chosen_handle_and_device_name_on_second_pen_and_survives_readonly_config()
    {
        let fx1 = setup_local_pen_fixture().await;
        let fx2 = setup_local_pen_fixture().await;

        let mut o1 = ScriptedIo::new(&[]);
        let door1 = run_pobox_open(
            fx1.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut o1,
        )
        .await
        .unwrap();

        let mut o2 = ScriptedIo::new(&[]);
        let door2 = run_pobox_open(
            fx2.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut o2,
        )
        .await
        .unwrap();

        let joiner_dir = LocalTestDir::new("reuse-identity");

        // Pen #1: interactive knock typing custom handle + non-hostname device name.
        let mut k1_io = ScriptedIo::new_interactive(&[
            &door1.door_key,
            "externaldev\n",
            "workstation-99\n",
        ]);
        run_pobox_knock(
            joiner_dir.path(),
            true,
            false,
            None,
            false,
            None,
            None,
            false,
            true,
            false,
            Some(fx1.registry_url.clone()),
            None,
            None,
            &mut k1_io,
        )
        .await
        .unwrap();

        let saved_cfg = load_config(joiner_dir.path(), true).unwrap();
        assert_eq!(saved_cfg.default_handle.as_deref(), Some("externaldev"));
        assert_eq!(saved_cfg.device_name.as_deref(), Some("workstation-99"));

        // Pen #2: pressing Enter at handle & device-name prompts reuses pen #1 choices!
        let mut k2_io = ScriptedIo::new_interactive(&[&door2.door_key, "\n", "\n"]);
        let (submitted2, _) = run_pobox_knock(
            joiner_dir.path(),
            true,
            false,
            None,
            false,
            None,
            None,
            false,
            true,
            false,
            Some(fx2.registry_url.clone()),
            None,
            None,
            &mut k2_io,
        )
        .await
        .unwrap();

        assert!(
            k2_io.prompts.contains("Your handle [externaldev]: "),
            "prompts={}",
            k2_io.prompts
        );
        assert!(
            k2_io.prompts.contains("Device name [workstation-99]: "),
            "prompts={}",
            k2_io.prompts
        );

        let owner2_kc = open_device_keychains(fx2.owner_dir.path()).unwrap();
        let client2 = RegistryClient::new(fx2.registry_url.clone(), true).unwrap();
        let batch2 =
            fetch_and_verify_door_drops(&owner2_kc, &client2, &fx2.sk_owner, &door2.door_id)
                .await
                .unwrap();
        assert_eq!(batch2.drops.len(), 1);
        assert_eq!(batch2.drops[0].knock.handle, "externaldev");
        assert_eq!(batch2.drops[0].knock.device_name, "workstation-99");
        assert_eq!(batch2.drops[0].knock.pk_device, submitted2.device_pubkey);

        // Read-only `0400` config.json MUST NOT fail an already-committed `knock`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cfg_file = crate::config::config_path(joiner_dir.path());
            std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o400)).unwrap();

            let fx3 = setup_local_pen_fixture().await;
            let mut o3 = ScriptedIo::new(&[]);
            let door3 = run_pobox_open(
                fx3.owner_dir.path(),
                true,
                true,
                Some("farm"),
                Some("10m"),
                Some(5),
                false,
                &mut o3,
            )
            .await
            .unwrap();

            let mut k3_io = ScriptedIo::new_interactive(&[
                &door3.door_key,
                "otherdev\n",
                "other-box\n",
            ]);
            run_pobox_knock(
                joiner_dir.path(),
                true,
                false,
                None,
                false,
                None,
                None,
                false,
                true,
                false,
                Some(fx3.registry_url.clone()),
                None,
                None,
                &mut k3_io,
            )
            .await
            .expect("read-only 0400 config.json must not fail knock");

            let reloaded = load_config(joiner_dir.path(), true).unwrap();
            assert_eq!(reloaded.default_handle.as_deref(), Some("externaldev"));
            assert_eq!(reloaded.device_name.as_deref(), Some("workstation-99"));
        }
    }

    #[tokio::test]
    async fn knock_interactive_confirms_valid_door_key_and_fails_closed_before_handle_on_invalid() {
        let fx = setup_local_pen_fixture().await;
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        // 1. Valid interactive knock emits secret-free format confirmation right after key prompt.
        let joiner_ok = LocalTestDir::new("confirm-valid-door-key");
        let mut ok_io = ScriptedIo::new_interactive(&[&opened.door_key, "alice\n", "alice-box\n"]);
        let _ = run_pobox_knock(
            joiner_ok.path(),
            true,
            false,
            None,
            false,
            None,
            None,
            false,
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut ok_io,
        )
        .await
        .unwrap();
        assert!(
            ok_io
                .prompts
                .contains("Door key (hgd1....): ✓ Door key received (hgd1 format OK)\n"),
            "expected immediate format confirmation after interactive door key prompt: {:?}",
            ok_io.prompts
        );
        assert!(
            !ok_io.prompts.contains(opened.door_key.as_str()),
            "confirmation line must never echo any part of the door key"
        );

        // 2. Interactive `--json` mode suppresses the human confirmation line.
        let joiner_json = LocalTestDir::new("confirm-json-silent");
        let mut json_io = ScriptedIo::new_interactive(&[&opened.door_key]);
        let _ = run_pobox_knock(
            joiner_json.path(),
            true,
            true,
            None,
            false,
            Some("bob"),
            Some("bob-box"),
            false,
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut json_io,
        )
        .await
        .unwrap();
        assert!(
            !json_io.prompts.contains("Door key received"),
            "--json mode must not print human confirmation line: {:?}",
            json_io.prompts
        );

        // 3. Invalid door key fails closed IMMEDIATELY before prompting for handle or device name,
        //    and never echoes the malformed input.
        let joiner_bad = LocalTestDir::new("confirm-invalid-door-key");
        let bogus_secret = "not-a-valid-door-key-super-secret-value";
        let mut bad_io = ScriptedIo::new_interactive(&[bogus_secret, "carol\n", "carol-box\n"]);
        let err = run_pobox_knock(
            joiner_bad.path(),
            true,
            false,
            None,
            false,
            None,
            None,
            false,
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut bad_io,
        )
        .await
        .expect_err("malformed door key must fail immediately");
        assert!(
            err.to_string().contains("hgd1."),
            "expected format error mentioning hgd1., got: {err}"
        );
        assert!(
            !err.to_string().contains(bogus_secret),
            "error must never echo the invalid secret input: {err}"
        );
        assert!(
            !bad_io.prompts.contains("Your handle"),
            "invalid door key must fail BEFORE handle prompt: {:?}",
            bad_io.prompts
        );
        assert!(
            !bad_io.prompts.contains("Device name"),
            "invalid door key must fail BEFORE device name prompt: {:?}",
            bad_io.prompts
        );
        assert!(
            !bad_io.prompts.contains("Door key received"),
            "invalid door key must not print confirmation: {:?}",
            bad_io.prompts
        );
    }

    #[tokio::test]
    async fn owner_open_own_device_full_flow_with_locked_vault_knock_and_single_step_approve() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let gid = ClientStore::open(fx.owner_dir.path().to_path_buf())
            .unwrap()
            .find_by_slug("farm")
            .unwrap()
            .group_id;

        // Seal the owner's `HGO1` vault with a password so it is strictly LOCKED on disk!
        let vault_pw = zeroize::Zeroizing::new("correct-horse-battery-staple".to_owned());
        let pw_file = fx.owner_dir.path().join("owner.pw");
        std::fs::write(&pw_file, format!("{}\n", &*vault_pw)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pw_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        {
            let mut store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
            let kc = open_device_keychains(fx.owner_dir.path()).unwrap();
            let sk_owner = crate::ops::load_owner_secret_key(&kc, gid).unwrap();
            let owner_kem = crate::ops::load_owner_kem_keypair(&kc, gid).unwrap();
            let sealed = crate::state::seal_active_hgo1_bundle(
                gid,
                &sk_owner,
                Some(&owner_kem),
                &vault_pw,
            )
            .unwrap();
            crate::state::OwnerKeyVault::open(fx.owner_dir.path())
                .unwrap()
                .write_sealed_active_vault(gid, &sealed)
                .unwrap();
            crate::state::OwnerKeyVault::open(fx.owner_dir.path())
                .unwrap()
                .wipe_legacy_plaintext_active_owner_files(gid)
                .unwrap();
            store
                .mutate_pen_atomic(&gid, |rec| {
                    rec.owner_vault_sealed = true;
                    Ok(())
                })
                .unwrap();
        }

        // 1. `hogman open --own-device` with LOCKED HGO1 vault & NO password_file MUST SUCCEED!
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            true,
            &mut open_io,
        )
        .await
        .expect("open --own-device must succeed without unlocking HGO1 vault");
        assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
        assert_eq!(opened.max_drops, 1);
        assert!(
            open_io.output.contains(
                "Own-device door opened for pen 'farm' (single-use, auto-closes in 1h)."
            ),
            "unexpected open --own-device header:\n{}",
            open_io.output
        );
        assert!(
            open_io.output.contains("Door key: hgd1."),
            "missing Door key line:\n{}",
            open_io.output
        );
        assert!(
            open_io.output.contains(
                "On your other device:  hogman knock --stdin  (paste key; no handle needed)"
            ),
            "missing knock handoff line:\n{}",
            open_io.output
        );
        assert!(
            open_io
                .output
                .contains("Back on this device:   hogman approve --pen farm"),
            "missing approve handoff line:\n{}",
            open_io.output
        );
        assert!(
            open_io.output.contains(
                "To host on that box:   hogman server enable <handle> <device-name>  (after approval)"
            ),
            "missing server enable hint:\n{}",
            open_io.output
        );

        // `open --show` human & `--json` also work while vault is locked.
        let mut show_io = ScriptedIo::new(&[]);
        run_pobox_open_show(fx.owner_dir.path(), true, false, Some("farm"), &mut show_io)
            .await
            .unwrap();
        assert!(
            show_io
                .output
                .contains("Back on this device:   hogman approve --pen farm"),
            "show output:\n{}",
            show_io.output
        );
        let mut show_json_io = ScriptedIo::new(&[]);
        run_pobox_open_show(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            &mut show_json_io,
        )
        .await
        .unwrap();
        let show_json: serde_json::Value = serde_json::from_str(&show_json_io.output).unwrap();
        assert_eq!(show_json["own_device"], true);
        assert_eq!(show_json["door_kind"], "add_own_device");

        // 2. Second device knocks:
        //    - `--server` rejected with exact `@marketing` plain-English hint
        //    - `--handle` rejected with exact error
        //    - `--stdin` WITHOUT `--handle` succeeds, uses wire placeholder `"own-device"`,
        //      and does NOT clobber existing `config.json` `default_handle`!
        let second_dir = LocalTestDir::new("owner-second-device");
        let _ = ClientStore::open(second_dir.path().to_path_buf()).unwrap();
        let pre_cfg = crate::config::HogmanConfig {
            default_handle: Some("existing-user".to_owned()),
            ..Default::default()
        };
        crate::config::save_config(second_dir.path(), &pre_cfg, true).unwrap();

        let mut srv_io = ScriptedIo::new(&[opened.door_key.as_str()]);
        let srv_err = run_pobox_knock(
            second_dir.path(),
            true,
            false,
            None,
            true,
            None,
            Some("owner-laptop"),
            true, // --server
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut srv_io,
        )
        .await
        .expect_err("knock --server on AddOwnDevice door must fail fast");
        assert_eq!(srv_err.to_string(), OWN_DEVICE_SERVER_FLAG_ERR);

        let mut handle_io = ScriptedIo::new(&[opened.door_key.as_str()]);
        let handle_err = run_pobox_knock(
            second_dir.path(),
            true,
            false,
            None,
            true,
            Some("alice"), // explicit --handle
            Some("owner-laptop"),
            false,
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut handle_io,
        )
        .await
        .expect_err("knock --handle on AddOwnDevice door must fail fast");
        assert_eq!(handle_err.to_string(), OWN_DEVICE_HANDLE_FLAG_ERR);

        // Interactive knock skips handle prompt completely and prompts ONLY for device name.
        let mut knock_io = ScriptedIo::new_interactive(&[&opened.door_key, "owner-laptop\n"]);
        let (submitted, outcome) = run_pobox_knock(
            second_dir.path(),
            true,
            false,
            None,
            false,
            None,
            None,
            false,
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut knock_io,
        )
        .await
        .expect("interactive knock on own-device door must succeed without handle prompt");
        assert_eq!(outcome, KnockWaitOutcome::TimedOut);
        assert_eq!(submitted.door_kind, DoorKind::AddOwnDevice);
        assert_eq!(submitted.handle, RESERVED_OWN_DEVICE_HANDLE);
        assert_eq!(submitted.device_name, "owner-laptop");
        assert!(
            !knock_io.prompts.contains("Your handle"),
            "own-device knock MUST NOT prompt for handle: {:?}",
            knock_io.prompts
        );
        assert!(
            knock_io.prompts.contains("Device name"),
            "own-device knock should still prompt for device name: {:?}",
            knock_io.prompts
        );
        let post_cfg = crate::config::load_config(second_dir.path(), true).unwrap();
        assert_eq!(
            post_cfg.default_handle.as_deref(),
            Some("existing-user"),
            "own-device knock MUST NOT clobber config.json default_handle with 'own-device'"
        );

        // 3. Removed `hogman device add` subcommand is rejected cleanly by clap.
        assert!(
            <super::super::Cli as clap::Parser>::try_parse_from([
                "hogman", "device", "add", "--pen", "farm"
            ])
            .is_err(),
            "`hogman device add` must be rejected cleanly by clap"
        );

        // 4. `hogman approve --pen farm`: single-step owner approval with SAS ONLY (zero
        //    OWNER-HANDLE prompt!), authenticates GET/DELETE with sk_transport, unlocks sk_owner
        //    at commit time via password_file, inherits owner handle, enables desktop hosting by
        //    default, and preserves pre-upgrade Phase-A DirectorySnapshot format when pen is pre-Phase-B!
        let mut approve_io = ScriptedIo::new(&["y\n"]);
        let approved = run_pobox_approve_with_password_file(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            false,
            Some(&pw_file),
            &mut approve_io,
        )
        .await
        .expect("single-step owner own-device approve must succeed");
        assert_eq!(approved, 1);
        assert!(
            !approve_io.prompts.contains("OWNER-HANDLE"),
            "own-device approve MUST skip OWNER-HANDLE collision prompt:\n{}",
            approve_io.prompts
        );
        assert!(
            approve_io.prompts.contains("Handle:      owner"),
            "approve prompt should display inherited owner handle:\n{}",
            approve_io.prompts
        );
        assert!(
            !approve_io.prompts.contains("Handle:      own-device"),
            "approve prompt must display inherited handle, not wire placeholder 'own-device':\n{}",
            approve_io.prompts
        );
        assert!(
            approve_io
                .output
                .contains("desktop hosting enabled")
                && approve_io
                    .output
                    .contains("To disable hosting on that device: hogman server disable owner owner-laptop"),
            "approve success output must print desktop hosting confirmation:\n{}",
            approve_io.output
        );
        // Single-use door closed and local secret wiped; zero `pobox/owner` envelopes used.
        assert!(
            client
                .pobox_get_door_payload(&opened.door_id)
                .await
                .unwrap()
                .is_none(),
            "single-use own-device door must be closed remotely"
        );
        assert!(
            fx.mock.lock().unwrap().owner_envelopes.is_empty(),
            "owner own-device direct approve must NOT bounce through pobox/owner"
        );

        // 5. Sync second device: active, non-host, inherits owner handle, ZERO sk_owner on second device!
        let mut s_store = ClientStore::open(second_dir.path().to_path_buf()).unwrap();
        let s_kc = open_device_keychains(second_dir.path()).unwrap();
        crate::ops::sync_pen_once(&mut s_store, &s_kc, "farm", None, false, true)
            .await
            .unwrap();
        assert!(
            load_owner_secret_key_opt(&s_kc, gid)
                .unwrap()
                .is_none(),
            "second device MUST hold zero sk_owner"
        );
        let s_rec = s_store.get_pen(&gid).unwrap();
        let s_dir = s_rec.directory.as_ref().expect("synced directory");
        let prof = s_dir
            .members
            .get(&submitted.device_pubkey)
            .expect("second device in directory");
        assert_eq!(prof.handle, "owner");
        assert_eq!(prof.device_name, "owner-laptop");
        assert_eq!(prof.member_id, None, "Phase A must emit member_id = None");
        assert!(
            s_dir.retired_handles.is_empty(),
            "Phase A must emit empty retired_handles"
        );
        assert_eq!(
            s_dir.handles_exhausted_at_unix, None,
            "Phase A must emit handles_exhausted_at_unix = None"
        );
    }

    #[tokio::test]
    async fn owner_own_device_approve_defense_in_depth_rejects_retired_inherited_handle() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            true,
            &mut open_io,
        )
        .await
        .unwrap();

        let second_dir = LocalTestDir::new("retired-guard-second");
        let mut s_store = ClientStore::open(second_dir.path().to_path_buf()).unwrap();
        let s_kc = open_device_keychains(second_dir.path()).unwrap();
        submit_pobox_knock(
            &mut s_store,
            &s_kc,
            &client,
            &opened.door_key,
            RESERVED_OWN_DEVICE_HANDLE,
            "second-box",
            false,
            true,
        )
        .await
        .unwrap();

        // Simulate an inconsistent cached directory where the owner's handle appears in
        // `retired_handles` while the remote out-of-log directory is unavailable (404).
        fx.mock.lock().unwrap().directory_cbor = None;
        let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
        let gid = o_store.find_by_slug("farm").unwrap().group_id;
        let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        o_store
            .mutate_pen_atomic(&gid, |rec| {
                rec.directory
                    .as_mut()
                    .unwrap()
                    .retired_handles
                    .insert("owner".to_owned(), [0x55u8; 16]);
                Ok(())
            })
            .unwrap();

        let sk_owner = load_owner_secret_key_opt(&o_kc, gid).unwrap().unwrap();
        let sk_opener = resolve_door_opener_key(&o_kc, gid, &opened.door_id).unwrap();
        let batch = fetch_and_verify_door_drops(&o_kc, &client, &sk_opener, &opened.door_id)
            .await
            .unwrap();
        let drop = &batch.drops[0];

        let err = approve_pobox_owner_own_device_drop(
            &mut o_store,
            &o_kc,
            &client,
            &sk_owner,
            &sk_opener,
            drop,
            true,
            false,
            false,
        )
        .await
        .expect_err("defense-in-depth retired_handles check must reject retired inherited handle");
        assert!(
            err.to_string().contains("marked retired"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn join_pen_init_and_rename_reject_reserved_own_device_handle_and_preserve_owner_guard() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

        // 1. `hogman member rename` rejects targeting `"own-device"`.
        {
            let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
            let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
            let err = crate::ops::rename_member(
                &mut o_store,
                &o_kc,
                "farm",
                "owner",
                "own-device",
                true,
                true,
            )
            .await
            .expect_err("member rename to 'own-device' must fail closed");
            assert!(
                err.to_string().contains("reserved"),
                "unexpected rename error: {err}"
            );
        }

        // 2. `JoinPen` door: `knock` with `--handle own-device` fails closed; raw hostile
        //    `KnockPayload` carrying `handle = "own-device"` is skipped/acked by `approve`
        //    AND rejected by `approve_pobox_join_drop`; `JoinPen` knock with owner's handle
        //    still enforces `OWNER-HANDLE` confirmation!
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();
        assert_eq!(opened.door_kind, DoorKind::JoinPen);

        let j1_dir = LocalTestDir::new("join-reserved-handle");
        let mut j1_io = ScriptedIo::new(&[opened.door_key.as_str()]);
        let err = run_pobox_knock(
            j1_dir.path(),
            true,
            false,
            None,
            true,
            Some("own-device"),
            Some("j1-box"),
            false,
            true,
            false,
            Some(fx.registry_url.clone()),
            None,
            None,
            &mut j1_io,
        )
        .await
        .expect_err("JoinPen knock with handle 'own-device' must fail closed");
        assert!(
            err.to_string().contains("reserved"),
            "unexpected JoinPen knock error: {err}"
        );

        // Craft raw KnockPayload directly (simulating a <= v0.2.13 client knocking on JoinPen
        // with handle = "own-device") and submit it to the JoinPen door.
        let (door_id, pin, door_secret) =
            hogman_dag::pobox::parse_door_key(&opened.door_key).unwrap();
        let door_cbor = client
            .pobox_get_door_payload(&door_id)
            .await
            .unwrap()
            .unwrap();
        let door = hogman_dag::pobox::verify_door_payload_bytes(&door_cbor, &door_id, &pin).unwrap();
        let sk_rogue = Ed25519SecretKey::generate().unwrap();
        let kem_rogue = HybridKemKeyPair::generate().unwrap();
        let ek_rogue = kem_rogue.public_key().unwrap();
        let pop_rogue = sign_device_pop(&sk_rogue, &door.group_id, &ek_rogue).unwrap();
        let mut rogue_knock = KnockPayload {
            version: POBOX_VERSION,
            door_id,
            group_id: door.group_id,
            opener_pubkey: door.opener_pubkey,
            pk_device: sk_rogue.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: ek_rogue,
            device_pop: pop_rogue,
            handle: RESERVED_OWN_DEVICE_HANDLE.to_owned(),
            device_name: "rogue-box".to_owned(),
            wants_host: false,
            sent_at_unix: crate::ops::unix_now_secs(),
            sig: Ed25519Signature([0u8; 64]),
        };
        rogue_knock.sign(&sk_rogue).unwrap();
        let sealed = hogman_dag::pobox::seal_door_drop(&door, &door_secret, &rogue_knock).unwrap();
        assert!(
            client
                .pobox_submit_door_drop(&door_id, &sealed.to_canonical_cbor().unwrap())
                .await
                .unwrap()
        );

        // Direct `approve_pobox_join_drop` rejects the hostile "own-device" handle.
        {
            let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
            let gid = o_store.find_by_slug("farm").unwrap().group_id;
            let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
            let sk_owner = load_owner_secret_key_opt(&o_kc, gid).unwrap().unwrap();
            let batch = fetch_and_verify_door_drops(&o_kc, &client, &sk_owner, &door_id)
                .await
                .unwrap();
            let err = approve_pobox_join_drop(
                &mut o_store,
                &o_kc,
                &client,
                &sk_owner,
                &batch.drops[0],
                true,
                false,
                None,
                false,
                None,
                false,
                false,
            )
            .await
            .expect_err("approve_pobox_join_drop must reject reserved 'own-device' handle");
            assert!(err.to_string().contains("reserved"));
        }

        // `run_pobox_approve` skips and acks the hostile "own-device" JoinPen drop cleanly.
        let mut skip_io = ScriptedIo::new(&[]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut skip_io,
            )
            .await
            .unwrap(),
            0
        );
        assert!(
            skip_io.prompts.contains("Skipping drop with invalid handle 'own-device'"),
            "expected invalid-handle skip message:\n{}",
            skip_io.prompts
        );

        // 3. Non-owner `--own-device` still opens `AddOwnDevice` (1/1) cleanly.
        let j2_dir = LocalTestDir::new("non-owner-own-device");
        let mut j2_store = ClientStore::open(j2_dir.path().to_path_buf()).unwrap();
        let j2_kc = open_device_keychains(j2_dir.path()).unwrap();
        submit_pobox_knock(
            &mut j2_store,
            &j2_kc,
            &client,
            &opened.door_key,
            "alice",
            "alice-box",
            false,
            true,
        )
        .await
        .unwrap();
        let mut approve_alice_io = ScriptedIo::new(&["y\n"]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut approve_alice_io,
            )
            .await
            .unwrap(),
            1
        );
        crate::ops::sync_pen_once(&mut j2_store, &j2_kc, "farm", None, false, true)
            .await
            .unwrap();
        let mut alice_open_io = ScriptedIo::new(&[]);
        let alice_door = run_pobox_open(
            j2_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            None,
            true, // non-owner explicitly passes --own-device
            &mut alice_open_io,
        )
        .await
        .expect("non-owner --own-device must succeed");
        assert_eq!(alice_door.door_kind, DoorKind::AddOwnDevice);
        assert_eq!(alice_door.max_drops, 1);
        assert!(alice_open_io.output.contains(
            "Back on this device:   hogman approve --pen farm  (verifies code & sends request to pen owner)"
        ));
    }

    #[tokio::test]
    async fn phase_b_fixture_guards_join_rename_and_allows_own_device_and_owner_lane() {
        use crate::ops::{load_verified_pen_gmk, rename_member, sync_pen_once};
        use hogman_dag::{MEMBER_ID_LEN, SignedDirectorySnapshot};

        // Heap-allocate the async state machine so debug builds stay well under Windows' 1 MiB
        // test thread stack.
        Box::pin(async {
            let fx = setup_local_pen_fixture().await;
            let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

            // Enroll alice while still Phase-A.
            let mut open_io = ScriptedIo::new(&[]);
            let join_door = Box::pin(run_pobox_open(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                Some(10),
                false,
                &mut open_io,
            ))
            .await
            .unwrap();

            let alice1_dir = LocalTestDir::new("pb-alice1");
            let mut a1_store = ClientStore::open(alice1_dir.path().to_path_buf()).unwrap();
            let a1_kc = open_device_keychains(alice1_dir.path()).unwrap();
            let a1_knock = Box::pin(submit_pobox_knock(
                &mut a1_store,
                &a1_kc,
                &client,
                &join_door.door_key,
                "alice",
                "alice-laptop",
                false,
                true,
            ))
            .await
            .unwrap();

            let mut app_io = ScriptedIo::new(&["y\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut app_io,
                ))
                .await
                .unwrap(),
                1
            );

            // Upgrade directory to a valid Phase-B fixture with member_ids, retired_handles,
            // and handles_exhausted_at_unix = Some(1_775_000_000).
            let mid_owner = [0x11u8; MEMBER_ID_LEN];
            let mid_alice = [0x22u8; MEMBER_ID_LEN];
            let mid_legacy = [0x55u8; MEMBER_ID_LEN];

            let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
            let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
            let gid = o_store.find_by_slug("farm").unwrap().group_id;
            let owner_dev_pk = o_store.get_pen(&gid).unwrap().device_pubkey;
            let (st, _) =
                sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                    .await
                    .unwrap();
            let gmk1 = load_verified_pen_gmk(&o_kc, &st).unwrap();
            let mut pb_dir = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
            pb_dir.members.get_mut(&owner_dev_pk).unwrap().member_id = Some(mid_owner);
            pb_dir
                .members
                .get_mut(&a1_knock.device_pubkey)
                .unwrap()
                .member_id = Some(mid_alice);
            pb_dir
                .retired_handles
                .insert("legacy-retired".to_owned(), mid_legacy);
            pb_dir.handles_exhausted_at_unix = Some(1_775_000_000);
            pb_dir.validate_display_fields().unwrap();

            let next_seq = o_store.get_pen(&gid).unwrap().directory_seq + 1;
            let signed_pb = SignedDirectorySnapshot::sign(
                &fx.sk_owner,
                gid,
                st.owner_epoch(),
                st.gmk_epoch(),
                next_seq,
                &gmk1,
                &pb_dir,
            )
            .unwrap();
            client
                .put_directory(&gid, &fx.sk_owner, &signed_pb.to_canonical_cbor().unwrap())
                .await
                .unwrap();
            o_store
                .mutate_pen_atomic(&gid, |r| {
                    r.directory = Some(pb_dir.clone());
                    r.directory_seq = next_seq;
                    Ok(())
                })
                .unwrap();

            // 1. JoinPen approve against handles-exhausted Phase-B DirectorySnapshot MUST fail closed.
            let dave_dir = LocalTestDir::new("pb-dave");
            let mut dave_store = ClientStore::open(dave_dir.path().to_path_buf()).unwrap();
            let dave_kc = open_device_keychains(dave_dir.path()).unwrap();
            let _dave_knock = Box::pin(submit_pobox_knock(
                &mut dave_store,
                &dave_kc,
                &client,
                &join_door.door_key,
                "dave",
                "dave-box",
                false,
                true,
            ))
            .await
            .unwrap();
            let join_batch =
                fetch_and_verify_door_drops(&o_kc, &client, &fx.sk_owner, &join_door.door_id)
                    .await
                    .unwrap();
            let join_err = Box::pin(approve_pobox_join_drop(
                &mut o_store,
                &o_kc,
                &client,
                &fx.sk_owner,
                &join_batch.drops[0],
                true,
                false,
                None,
                false,
                None,
                false,
                false,
            ))
            .await
            .expect_err("JoinPen approve on exhausted Phase-B pen must fail closed");
            assert!(
                join_err.to_string().contains("exhausted")
                    && join_err.to_string().contains("--clear-retired-handles"),
                "unexpected exhausted JoinPen error: {join_err}"
            );
            close_pobox_door(&mut o_store, &o_kc, &client, &fx.sk_owner, &gid, &join_door.door_id)
                .await
                .unwrap();

            // 2. member rename against handles-exhausted Phase-B DirectorySnapshot MUST fail closed.
            let rename_err =
                Box::pin(rename_member(&mut o_store, &o_kc, "farm", "alice", "alicia", false, true))
                    .await
                    .expect_err("member rename on exhausted Phase-B pen must fail closed");
            assert!(
                rename_err.to_string().contains("exhausted")
                    && rename_err.to_string().contains("--clear-retired-handles"),
                "unexpected exhausted rename error: {rename_err}"
            );

            // 3. --own-device approve against Phase-B pen MUST succeed, inherit owner's member_id,
            //    and preserve retired_handles + handles_exhausted_at_unix!
            let mut own_open_io = ScriptedIo::new(&[]);
            let own_door = Box::pin(run_pobox_open(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                None,
                true,
                &mut own_open_io,
            ))
            .await
            .unwrap();
            let own2_dir = LocalTestDir::new("pb-owner2");
            let mut own2_store = ClientStore::open(own2_dir.path().to_path_buf()).unwrap();
            let own2_kc = open_device_keychains(own2_dir.path()).unwrap();
            let own2_knock = Box::pin(submit_pobox_knock(
                &mut own2_store,
                &own2_kc,
                &client,
                &own_door.door_key,
                RESERVED_OWN_DEVICE_HANDLE,
                "owner-laptop",
                false,
                true,
            ))
            .await
            .unwrap();
            let mut own_app_io = ScriptedIo::new(&["y\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut own_app_io,
                ))
                .await
                .unwrap(),
                1
            );
            o_store.reload().unwrap();
            let dir_after_own = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
            assert_eq!(
                dir_after_own.members[&own2_knock.device_pubkey].handle,
                "owner"
            );
            assert_eq!(
                dir_after_own.members[&own2_knock.device_pubkey].member_id,
                Some(mid_owner)
            );
            assert_eq!(
                dir_after_own.retired_handles.get("legacy-retired"),
                Some(&mid_legacy)
            );
            assert_eq!(dir_after_own.handles_exhausted_at_unix, Some(1_775_000_000));

            // 4. Owner-lane DeviceAddRequest from alice-laptop adding alice-tablet against Phase-B
            //    MUST succeed, inherit mid_alice, and preserve retired_handles + exhaustion latch!
            Box::pin(sync_pen_once(&mut a1_store, &a1_kc, "farm", None, false, true))
                .await
                .unwrap();
            let mut a1_open_io = ScriptedIo::new(&[]);
            let a1_own_door = Box::pin(run_pobox_open(
                alice1_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                None,
                true,
                &mut a1_open_io,
            ))
            .await
            .unwrap();
            let alice2_dir = LocalTestDir::new("pb-alice2");
            let mut a2_store = ClientStore::open(alice2_dir.path().to_path_buf()).unwrap();
            let a2_kc = open_device_keychains(alice2_dir.path()).unwrap();
            let a2_knock = Box::pin(submit_pobox_knock(
                &mut a2_store,
                &a2_kc,
                &client,
                &a1_own_door.door_key,
                RESERVED_OWN_DEVICE_HANDLE,
                "alice-tablet",
                false,
                true,
            ))
            .await
            .unwrap();
            let mut a1_fwd_io = ScriptedIo::new(&[a2_knock.sas.as_str()]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    alice1_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut a1_fwd_io,
                ))
                .await
                .unwrap(),
                1
            );
            let mut app_a2_io = ScriptedIo::new(&["y\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut app_a2_io,
                ))
                .await
                .unwrap(),
                1
            );
            o_store.reload().unwrap();
            let dir_after_a2 = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
            assert_eq!(
                dir_after_a2.members[&a2_knock.device_pubkey].handle,
                "alice"
            );
            assert_eq!(
                dir_after_a2.members[&a2_knock.device_pubkey].member_id,
                Some(mid_alice)
            );
            assert_eq!(
                dir_after_a2.retired_handles.get("legacy-retired"),
                Some(&mid_legacy)
            );
            assert_eq!(dir_after_a2.handles_exhausted_at_unix, Some(1_775_000_000));
            dir_after_a2.validate_display_fields().unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn phase_b_fixture_kick_and_self_revoke_retire_handles_and_handle_512_cap() {
        use crate::ops::{kick_devices, load_verified_pen_gmk};
        use hogman_dag::{
            AddDeviceOp, LogOp, MAX_RETIRED_HANDLES, MEMBER_ID_LEN, MemberProfile,
            PROTOCOL_VERSION, SelfRevokeDeviceOp, SignedDirectorySnapshot, UnsignedLogEntry,
            wrap_gmk,
        };

        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
        let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        let gid = o_store.find_by_slug("farm").unwrap().group_id;
        let owner_dev_pk = o_store.get_pen(&gid).unwrap().device_pubkey;
        let (mut st, _) =
            sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                .await
                .unwrap();
        let gmk1 = load_verified_pen_gmk(&o_kc, &st).unwrap();

        let mid_owner = [0x11u8; MEMBER_ID_LEN];
        let mid_alice = [0x22u8; MEMBER_ID_LEN];
        let mid_bob = [0x33u8; MEMBER_ID_LEN];
        let mid_carol = [0x44u8; MEMBER_ID_LEN];
        let mid_legacy = [0x55u8; MEMBER_ID_LEN];

        let mut add_dev = |handle: &str, dev_name: &str, mid: [u8; MEMBER_ID_LEN]| {
            let sk = Ed25519SecretKey::generate().unwrap();
            let kem = HybridKemKeyPair::generate().unwrap();
            let ek = kem.public_key().unwrap();
            let pop = sign_device_pop(&sk, &gid, &ek).unwrap();
            let wrap = wrap_gmk(
                &gmk1,
                &ek,
                &gid,
                st.owner_epoch(),
                st.gmk_epoch(),
                &sk.public_key(),
            )
            .unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: st.head_seq() + 1,
                prev_hash: st.head_hash(),
                owner_epoch: st.owner_epoch(),
                recovery_epoch: st.recovery_epoch(),
                author: fx.sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(wrap.wrap_alg),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek,
                    device_pop: pop,
                    is_host: false,
                    device_wrap: wrap,
                })),
            }
            .sign(&fx.sk_owner)
            .unwrap();
            st.apply_entry(entry.clone(), None).unwrap();
            (
                sk,
                entry,
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: dev_name.to_owned(),
                    member_id: Some(mid),
                },
            )
        };

        let (a1_sk, a1_entry, a1_prof) = add_dev("alice", "alice-laptop", mid_alice);
        let (a2_sk, a2_entry, a2_prof) = add_dev("alice", "alice-phone", mid_alice);
        let (bob_sk, bob_entry, bob_prof) = add_dev("bob", "bob-box", mid_bob);
        let (carol_sk, carol_entry, carol_prof) = add_dev("carol", "carol-box", mid_carol);
        for e in [&a1_entry, &a2_entry, &bob_entry, &carol_entry] {
            client.append_entry(&fx.sk_owner, &gid, e, None, &[]).await.unwrap();
        }

        let mut pb_dir = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        pb_dir.members.get_mut(&owner_dev_pk).unwrap().member_id = Some(mid_owner);
        pb_dir.members.insert(a1_sk.public_key(), a1_prof);
        pb_dir.members.insert(a2_sk.public_key(), a2_prof);
        pb_dir.members.insert(bob_sk.public_key(), bob_prof);
        pb_dir.members.insert(carol_sk.public_key(), carol_prof);
        pb_dir
            .retired_handles
            .insert("legacy-retired".to_owned(), mid_legacy);
        pb_dir.validate_display_fields().unwrap();

        let dir_seq = o_store.get_pen(&gid).unwrap().directory_seq + 1;
        let signed_pb = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            gid,
            st.owner_epoch(),
            st.gmk_epoch(),
            dir_seq,
            &gmk1,
            &pb_dir,
        )
        .unwrap();
        client
            .put_directory(&gid, &fx.sk_owner, &signed_pb.to_canonical_cbor().unwrap())
            .await
            .unwrap();
        o_store.save_pen_authority_log(&st).unwrap();
        o_store
            .mutate_pen_atomic(&gid, |r| {
                r.record_verified_authority_head(&st);
                r.directory = Some(pb_dir);
                r.directory_seq = dir_seq;
                Ok(())
            })
            .unwrap();

        // 1. Kick 1 of 2 devices for @alice (`alice-laptop`): @alice stays active (NOT retired)!
        kick_devices(&mut o_store, &o_kc, "farm", &[a1_sk.public_key()], true)
            .await
            .expect("kick 1 of 2 alice devices must succeed");
        // Lightweight pobox MockState does not auto-clear previous-epoch out-of-log directory on
        // GMK-rotating append_entry (real registry clears stale gmk_epoch directory on RevokeDevice).
        fx.mock.lock().unwrap().directory_cbor = None;
        o_store.reload().unwrap();
        let dir1 = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        assert!(!dir1.members.contains_key(&a1_sk.public_key()));
        assert!(dir1.members.contains_key(&a2_sk.public_key()));
        assert!(!dir1.retired_handles.contains_key("alice"));
        assert_eq!(dir1.retired_handles.get("legacy-retired"), Some(&mid_legacy));

        // 2. Bob self-revokes (`SelfRevokeDevice`), then owner kicks alice's last device:
        //    BOTH ("alice", mid_alice) AND self-revoked ("bob", mid_bob) are retired cleanly!
        let (st_pre_sr, _) =
            sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                .await
                .unwrap();
        let sr_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: st_pre_sr.head_seq() + 1,
            prev_hash: st_pre_sr.head_hash(),
            owner_epoch: st_pre_sr.owner_epoch(),
            recovery_epoch: st_pre_sr.recovery_epoch(),
            author: bob_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
                device_pubkey: bob_sk.public_key(),
            }),
        }
        .sign(&bob_sk)
        .unwrap();
        client
            .append_entry(&bob_sk, &gid, &sr_entry, None, &[])
            .await
            .unwrap();

        kick_devices(&mut o_store, &o_kc, "farm", &[a2_sk.public_key()], true)
            .await
            .expect("kicking last alice device after bob self-revoke must succeed");
        o_store.reload().unwrap();
        let dir2 = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        assert_eq!(dir2.retired_handles.get("alice"), Some(&mid_alice));
        assert_eq!(dir2.retired_handles.get("bob"), Some(&mid_bob));
        assert_eq!(dir2.retired_handles.get("legacy-retired"), Some(&mid_legacy));
        assert_eq!(dir2.handles_exhausted_at_unix, None);

        // 3. Fill retired_handles to exact 512 cap, then kick carol's sole device:
        //    revocation MUST STILL SUCCEED, keep all 512 entries, and set
        //    handles_exhausted_at_unix = Some(ts) (> 0)!
        let (st_pre_cap, _) =
            sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                .await
                .unwrap();
        let gmk_cur = load_verified_pen_gmk(&o_kc, &st_pre_cap).unwrap();
        let mut cap_dir = dir2;
        let mut idx = 0usize;
        while cap_dir.retired_handles.len() < MAX_RETIRED_HANDLES {
            let mut id = [0u8; MEMBER_ID_LEN];
            id[0] = ((idx + 1) & 0xff) as u8;
            id[1] = (((idx + 1) >> 8) & 0xff) as u8;
            id[15] = 0x88;
            cap_dir
                .retired_handles
                .insert(format!("cap-filler-{idx:04}"), id);
            idx += 1;
        }
        let cap_seq = o_store.get_pen(&gid).unwrap().directory_seq + 1;
        let signed_cap = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            gid,
            st_pre_cap.owner_epoch(),
            st_pre_cap.gmk_epoch(),
            cap_seq,
            &gmk_cur,
            &cap_dir,
        )
        .unwrap();
        client
            .put_directory(&gid, &fx.sk_owner, &signed_cap.to_canonical_cbor().unwrap())
            .await
            .unwrap();
        o_store
            .mutate_pen_atomic(&gid, |r| {
                r.directory = Some(cap_dir);
                r.directory_seq = cap_seq;
                Ok(())
            })
            .unwrap();

        kick_devices(&mut o_store, &o_kc, "farm", &[carol_sk.public_key()], true)
            .await
            .expect("kicking last carol device at 512 retired_handles cap MUST still succeed");
        o_store.reload().unwrap();
        let dir3 = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        assert!(!dir3.members.contains_key(&carol_sk.public_key()));
        assert_eq!(dir3.retired_handles.len(), MAX_RETIRED_HANDLES);
        assert!(!dir3.retired_handles.contains_key("carol"));
        assert!(
            dir3.handles_exhausted_at_unix.is_some_and(|ts| ts > 0),
            "512-cap overflow on kick must latch handles_exhausted_at_unix > 0"
        );
        dir3.validate_display_fields().unwrap();
    }

    #[tokio::test]
    async fn cli_own_device_backfill_requires_matching_typed_6_digit_sas_and_inherits_phase_b_member_id()
    {
        use crate::ops::load_verified_pen_gmk;
        use hogman_dag::{
            AddDeviceOp, LogOp, MEMBER_ID_LEN, PROTOCOL_VERSION, SignedDirectorySnapshot,
            UnsignedLogEntry, wrap_gmk,
        };

        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

        // Upgrade pen directory to Phase-B (`owner` has mid_owner + existing retired handle).
        let mid_owner = [0xA5u8; MEMBER_ID_LEN];
        let mid_former = [0x5Au8; MEMBER_ID_LEN];
        let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
        let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
        let gid = o_store.find_by_slug("farm").unwrap().group_id;
        let owner_dev_pk = o_store.get_pen(&gid).unwrap().device_pubkey;
        let (mut st, _) =
            sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                .await
                .unwrap();
        let gmk = load_verified_pen_gmk(&o_kc, &st).unwrap();

        let mut pb_dir = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        pb_dir.members.get_mut(&owner_dev_pk).unwrap().member_id = Some(mid_owner);
        pb_dir
            .retired_handles
            .insert("former".to_owned(), mid_former);
        let dir_seq = o_store.get_pen(&gid).unwrap().directory_seq + 1;
        let signed_pb = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            gid,
            st.owner_epoch(),
            st.gmk_epoch(),
            dir_seq,
            &gmk,
            &pb_dir,
        )
        .unwrap();
        client
            .put_directory(&gid, &fx.sk_owner, &signed_pb.to_canonical_cbor().unwrap())
            .await
            .unwrap();
        o_store
            .mutate_pen_atomic(&gid, |r| {
                r.directory = Some(pb_dir);
                r.directory_seq = dir_seq;
                Ok(())
            })
            .unwrap();

        // Owner opens single-use --own-device door, second device knocks.
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            true,
            &mut open_io,
        )
        .await
        .unwrap();
        let second_dir = LocalTestDir::new("cli-bf-second");
        let mut s_store = ClientStore::open(second_dir.path().to_path_buf()).unwrap();
        let s_kc = open_device_keychains(second_dir.path()).unwrap();
        let knocked = submit_pobox_knock(
            &mut s_store,
            &s_kc,
            &client,
            &opened.door_key,
            RESERVED_OWN_DEVICE_HANDLE,
            "owner-backup",
            false,
            true,
        )
        .await
        .unwrap();

        // Simulate crash between Layer-0 AddDevice and PUT /directory: device is active in
        // Layer-0 but absent from DirectorySnapshot.members, while drop remains on the door.
        let sk_opener = resolve_door_opener_key(&o_kc, gid, &opened.door_id).unwrap();
        let batch = fetch_and_verify_door_drops(&o_kc, &client, &sk_opener, &opened.door_id)
            .await
            .unwrap();
        let drop = &batch.drops[0];
        let device_wrap = wrap_gmk(
            &gmk,
            &drop.knock.ek_device,
            &gid,
            st.owner_epoch(),
            st.gmk_epoch(),
            &drop.knock.pk_device,
        )
        .unwrap();
        let add_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: st.head_seq() + 1,
            prev_hash: st.head_hash(),
            owner_epoch: st.owner_epoch(),
            recovery_epoch: st.recovery_epoch(),
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(device_wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: drop.knock.pk_device,
                device_key_alg: drop.knock.device_key_alg,
                device_ek: drop.knock.ek_device.clone(),
                device_pop: drop.knock.device_pop,
                is_host: false,
                device_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        st.apply_entry(add_entry.clone(), None).unwrap();
        client
            .append_entry(&fx.sk_owner, &gid, &add_entry, None, &[])
            .await
            .unwrap();

        // 1. Direct backfill helper with sas_confirmed = false MUST fail closed.
        let mut hydrated =
            load_or_hydrate_directory(&o_store, &o_kc, &st, Some(&client), &fx.sk_owner)
                .await
                .unwrap();
        let unconfirmed_err = backfill_owner_own_device_directory_if_missing(
            &mut o_store,
            &o_kc,
            &client,
            &fx.sk_owner,
            &st,
            &mut hydrated,
            &owner_dev_pk,
            &knocked.device_pubkey,
            "owner-backup".to_owned(),
            false,
        )
        .await
        .expect_err("backfill with sas_confirmed=false must fail closed");
        assert!(unconfirmed_err.to_string().contains("verification code"));

        // 2. CLI with empty stdin (missing SAS / EOF) MUST fail closed.
        let mut eof_io = ScriptedIo::new(&[]);
        let eof_err = run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut eof_io,
        )
        .await
        .expect_err("missing SAS (EOF) must fail closed on own-device backfill");
        assert!(eof_err.to_string().contains("EOF"));
        assert!(
            eof_io.prompts.contains(&format!("Verify code: {}", knocked.sas)),
            "backfill prompt must display exact 6-digit SAS:\n{}",
            eof_io.prompts
        );
        o_store.reload().unwrap();
        assert!(
            !o_store
                .get_pen(&gid)
                .unwrap()
                .directory
                .as_ref()
                .unwrap()
                .members
                .contains_key(&knocked.device_pubkey),
            "EOF must not backfill directory"
        );

        // 3. CLI with bare "y" (not 6-digit SAS) MUST NOT backfill!
        let mut yes_io = ScriptedIo::new(&["y\n"]);
        run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut yes_io,
        )
        .await
        .unwrap();
        assert!(yes_io.prompts.contains("Verification code mismatch"));
        o_store.reload().unwrap();
        assert!(
            !o_store
                .get_pen(&gid)
                .unwrap()
                .directory
                .as_ref()
                .unwrap()
                .members
                .contains_key(&knocked.device_pubkey),
            "plain 'y' must not bypass typed 6-digit SAS on own-device backfill"
        );

        // 4. CLI with wrong 6-digit SAS MUST NOT backfill!
        let wrong_sas = if knocked.sas == "000-000" {
            "999-999\n"
        } else {
            "000-000\n"
        };
        let mut wrong_io = ScriptedIo::new(&[wrong_sas]);
        run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut wrong_io,
        )
        .await
        .unwrap();
        assert!(wrong_io.prompts.contains("Verification code mismatch"));
        o_store.reload().unwrap();
        assert!(
            !o_store
                .get_pen(&gid)
                .unwrap()
                .directory
                .as_ref()
                .unwrap()
                .members
                .contains_key(&knocked.device_pubkey),
            "wrong 6-digit SAS must not backfill directory"
        );

        // 5. CLI with exact matching 6-digit SAS MUST backfill, inherit owner's Phase-B
        //    member_id, preserve retired_handles, and ack the drop!
        let good_line = format!("{}\n", knocked.sas);
        let mut ok_io = ScriptedIo::new(&[good_line.as_str()]);
        run_pobox_approve(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            false,
            &mut ok_io,
        )
        .await
        .expect("matching 6-digit SAS backfill must succeed");
        assert!(
            ok_io
                .output
                .contains("Backfilled directory entry for 'owner' (owner-backup)."),
            "unexpected backfill output:\n{}",
            ok_io.output
        );

        o_store.reload().unwrap();
        let dir_after = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        let prof = dir_after
            .members
            .get(&knocked.device_pubkey)
            .expect("backfilled device must be present in directory");
        assert_eq!(prof.handle, "owner");
        assert_eq!(prof.device_name, "owner-backup");
        assert_eq!(prof.member_id, Some(mid_owner));
        assert_eq!(dir_after.retired_handles.get("former"), Some(&mid_former));
        dir_after.validate_display_fields().unwrap();
    }

    #[tokio::test]
    async fn bare_open_on_non_owner_fails_closed_with_own_device_hint() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

        let mut open_io = ScriptedIo::new(&[]);
        let join_door = run_pobox_open(
            fx.owner_dir.path(),
            true,
            false,
            Some("farm"),
            Some("10m"),
            Some(5),
            false,
            &mut open_io,
        )
        .await
        .unwrap();

        let alice_dir = LocalTestDir::new("bare-open-non-owner");
        let mut a_store = ClientStore::open(alice_dir.path().to_path_buf()).unwrap();
        let a_kc = open_device_keychains(alice_dir.path()).unwrap();
        submit_pobox_knock(
            &mut a_store,
            &a_kc,
            &client,
            &join_door.door_key,
            "alice",
            "alice-laptop",
            false,
            true,
        )
        .await
        .unwrap();
        let mut app_io = ScriptedIo::new(&["y\n"]);
        assert_eq!(
            run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut app_io,
            )
            .await
            .unwrap(),
            1
        );
        crate::ops::sync_pen_once(&mut a_store, &a_kc, "farm", None, false, true)
            .await
            .unwrap();

        // Bare `hogman open` on non-owner MUST fail closed BEFORE any network call!
        // Point Alice's `registry_url` at a counting TCP listener (and also test a dead port)
        // AND even with a locally tracked open door in `pobox_doors.json`, assert ZERO connections!
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let counting_addr = listener.local_addr().unwrap();
        let hits_bg = std::sync::Arc::clone(&hits);
        let counting_srv = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let gid = a_store.find_by_slug("farm").unwrap().group_id;
        let orig_url = a_store.get_pen(&gid).unwrap().registry_url.clone();
        a_store
            .mutate_pen_atomic(&gid, |r| {
                r.registry_url = Url::parse(&format!("http://{counting_addr}")).unwrap();
                Ok(())
            })
            .unwrap();

        let mut bare_io = ScriptedIo::new(&[]);
        let err = run_pobox_open(
            alice_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            false,
            &mut bare_io,
        )
        .await
        .expect_err("bare hogman open on non-owner must fail closed before network");
        assert_eq!(
            err.to_string(),
            "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
        );
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "bare hogman open on a non-owner MUST NOT touch the network"
        );
        counting_srv.abort();

        // Also verify against an unreachable dead registry URL (`http://127.0.0.1:1`).
        a_store
            .mutate_pen_atomic(&gid, |r| {
                r.registry_url = Url::parse("http://127.0.0.1:1").unwrap();
                Ok(())
            })
            .unwrap();
        let mut dead_io = ScriptedIo::new(&[]);
        let dead_err = run_pobox_open(
            alice_dir.path(),
            true,
            false,
            Some("farm"),
            None,
            None,
            false,
            &mut dead_io,
        )
        .await
        .expect_err("bare hogman open on non-owner with dead registry must still fail pre-network");
        assert_eq!(
            dead_err.to_string(),
            "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
        );

        // Restore live registry URL and verify `hogman open --show` with no open door hints `--own-device`.
        a_store
            .mutate_pen_atomic(&gid, |r| {
                r.registry_url = orig_url;
                Ok(())
            })
            .unwrap();
        let mut show_io = ScriptedIo::new(&[]);
        let show_err =
            run_pobox_open_show(alice_dir.path(), true, false, Some("farm"), &mut show_io)
                .await
                .expect_err("open --show with no open door must fail");
        assert!(
            show_err
                .to_string()
                .contains("hogman open --own-device --pen farm"),
            "unexpected non-owner open --show error: {show_err}"
        );
    }

    #[tokio::test]
    async fn unified_own_device_enrollment_e2e_for_both_owner_and_non_owner_member() {
        Box::pin(async {
            let fx = setup_local_pen_fixture().await;
            let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

            // Enroll member `alice` first via owner `JoinPen`.
            let mut join_open_io = ScriptedIo::new(&[]);
            let join_door = Box::pin(run_pobox_open(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                Some("10m"),
                Some(5),
                false,
                &mut join_open_io,
            ))
            .await
            .unwrap();
            let alice1_dir = LocalTestDir::new("unified-alice1");
            let mut a1_store = ClientStore::open(alice1_dir.path().to_path_buf()).unwrap();
            let a1_kc = open_device_keychains(alice1_dir.path()).unwrap();
            Box::pin(submit_pobox_knock(
                &mut a1_store,
                &a1_kc,
                &client,
                &join_door.door_key,
                "alice",
                "alice-laptop",
                false,
                true,
            ))
            .await
            .unwrap();
            let mut app_alice_io = ScriptedIo::new(&["y\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut app_alice_io,
                ))
                .await
                .unwrap(),
                1
            );
            Box::pin(crate::ops::sync_pen_once(
                &mut a1_store,
                &a1_kc,
                "farm",
                None,
                false,
                true,
            ))
            .await
            .unwrap();

            // Close the owner's JoinPen door so owner can open an `--own-device` door.
            let mut close_io = ScriptedIo::new(&[]);
            Box::pin(run_pobox_close(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                false,
                None,
                &mut close_io,
            ))
            .await
            .unwrap();

            // Part A: Owner `open --own-device` -> `knock --stdin` -> `approve` (1-step direct commit).
            let mut owner_open_io = ScriptedIo::new(&[]);
            let owner_own_door = Box::pin(run_pobox_open(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                None,
                true,
                &mut owner_open_io,
            ))
            .await
            .unwrap();
            assert_eq!(owner_own_door.door_kind, DoorKind::AddOwnDevice);
            assert!(
                owner_open_io.output.contains(
                    "Own-device door opened for pen 'farm' (single-use, auto-closes in 1h)."
                )
            );
            assert!(
                owner_open_io
                    .output
                    .contains("Back on this device:   hogman approve --pen farm\n")
            );
            assert!(owner_open_io.output.contains(
                "To host on that box:   hogman server enable <handle> <device-name>  (after approval)"
            ));

            let owner2_dir = LocalTestDir::new("unified-owner2");
            let mut o2_knock_io = ScriptedIo::new(&[owner_own_door.door_key.as_str()]);
            let (o2_sub, _) = Box::pin(run_pobox_knock(
                owner2_dir.path(),
                true,
                false,
                None,
                true,
                None,
                Some("owner-desktop"),
                false,
                true,
                false,
                Some(fx.registry_url.clone()),
                None,
                None,
                &mut o2_knock_io,
            ))
            .await
            .unwrap();
            assert_eq!(o2_sub.handle, RESERVED_OWN_DEVICE_HANDLE);

            let mut owner_app_io = ScriptedIo::new(&["y\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut owner_app_io,
                ))
                .await
                .unwrap(),
                1
            );
            assert!(fx.mock.lock().unwrap().owner_envelopes.is_empty());

            // Part B: Non-owner member `approve` with 0 open doors (human + --json).
            let mut empty_mem_io = ScriptedIo::new(&[]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    alice1_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    true, // --no-auto-renew must not break non-owner approve
                    &mut empty_mem_io,
                ))
                .await
                .unwrap(),
                0
            );
            assert!(
                empty_mem_io
                    .output
                    .contains("No pending own-device requests for pen 'farm'.")
                    && empty_mem_io
                        .output
                        .contains("hogman open --own-device --pen farm"),
                "unexpected empty non-owner approve output:\n{}",
                empty_mem_io.output
            );
            let mut empty_mem_json_io = ScriptedIo::new(&[]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    alice1_dir.path(),
                    true,
                    true,
                    Some("farm"),
                    None,
                    false,
                    &mut empty_mem_json_io,
                ))
                .await
                .unwrap(),
                0
            );
            assert!(empty_mem_json_io.output.is_empty());

            // Part C: Non-owner `open --own-device` -> `knock --stdin` -> `approve --json` (forwards)
            //         -> owner `approve` (commits).
            let mut a1_open_io = ScriptedIo::new(&[]);
            let a1_door = Box::pin(run_pobox_open(
                alice1_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                None,
                true,
                &mut a1_open_io,
            ))
            .await
            .unwrap();
            assert_eq!(a1_door.door_kind, DoorKind::AddOwnDevice);
            assert!(a1_open_io.output.contains(
                "Own-device door opened for pen 'farm' (single-use, auto-closes in 1h)."
            ));
            assert!(a1_open_io.output.contains(
                "Back on this device:   hogman approve --pen farm  (verifies code & sends request to pen owner)"
            ));
            assert!(!a1_open_io.output.contains("hogman server enable"));

            // With an open door and 0 drops, human `approve` suggests `hogman open --show`.
            let mut a1_zero_drop_io = ScriptedIo::new(&[]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    alice1_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut a1_zero_drop_io,
                ))
                .await
                .unwrap(),
                0
            );
            assert!(
                a1_zero_drop_io
                    .output
                    .contains("Run 'hogman open --show' to view your active door key."),
                "unexpected open-door 0-drop output:\n{}",
                a1_zero_drop_io.output
            );

            // Second device knocks via `--stdin` without `--handle`.
            let alice2_dir = LocalTestDir::new("unified-alice2");
            let mut a2_knock_io = ScriptedIo::new(&[a1_door.door_key.as_str()]);
            let (a2_sub, _) = Box::pin(run_pobox_knock(
                alice2_dir.path(),
                true,
                false,
                None,
                true,
                None,
                Some("alice-phone"),
                false,
                true,
                false,
                Some(fx.registry_url.clone()),
                None,
                None,
                &mut a2_knock_io,
            ))
            .await
            .unwrap();
            assert_eq!(a2_sub.handle, RESERVED_OWN_DEVICE_HANDLE);

            // Non-owner `hogman approve` MUST reject bare `y` and wrong 6-digit SAS (requiring exact
            // typed 6-digit SAS before forwarding!).
            let fake_pw_file = alice1_dir.path().join("never-opened.pw");
            let mut a1_bare_y_io = ScriptedIo::new(&["y\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve_with_password_file(
                    alice1_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    true,
                    false,
                    Some(&fake_pw_file),
                    &mut a1_bare_y_io,
                ))
                .await
                .unwrap(),
                0
            );
            assert!(
                a1_bare_y_io
                    .prompts
                    .contains("Verification code mismatch; skipping own-device request."),
                "bare `y` must be rejected on member approve:\n{}",
                a1_bare_y_io.prompts
            );
            assert!(fx.mock.lock().unwrap().owner_envelopes.is_empty());

            let wrong_sas = if a2_sub.sas == "000-000" {
                "999-999"
            } else {
                "000-000"
            };
            let mut a1_wrong_sas_io = ScriptedIo::new(&[wrong_sas]);
            assert_eq!(
                Box::pin(run_pobox_approve_with_password_file(
                    alice1_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    true,
                    false,
                    Some(&fake_pw_file),
                    &mut a1_wrong_sas_io,
                ))
                .await
                .unwrap(),
                0
            );
            assert!(fx.mock.lock().unwrap().owner_envelopes.is_empty());

            // Exact typed 6-digit SAS (even without dash, and with `--no-auto-renew` + nonexistent
            // `--password-file` proving HGO1 is NEVER touched on non-owner devices!) forwards cleanly!
            let compact_sas = a2_sub.sas.replace('-', "");
            let mut a1_fwd_json_io = ScriptedIo::new(&[compact_sas.as_str()]);
            assert_eq!(
                Box::pin(run_pobox_approve_with_password_file(
                    alice1_dir.path(),
                    true,
                    true,
                    Some("farm"),
                    None,
                    true,
                    false,
                    Some(&fake_pw_file),
                    &mut a1_fwd_json_io,
                ))
                .await
                .unwrap(),
                1
            );
            assert!(
                a1_fwd_json_io.prompts.contains("Handle:      alice"),
                "member approve must show inherited handle, not wire placeholder:\n{}",
                a1_fwd_json_io.prompts
            );
            assert!(!a1_fwd_json_io.prompts.contains("Handle:      own-device"));
            let fwd_json: serde_json::Value =
                serde_json::from_str(&a1_fwd_json_io.output).expect("valid JSON output");
            assert_eq!(fwd_json["action"], "forwarded_to_owner");
            assert_eq!(fwd_json["pen_slug"], "farm");
            assert_eq!(fwd_json["device_name"], "alice-phone");
            assert_eq!(fwd_json["device_pubkey"], a2_sub.device_pubkey.to_hex());
            assert_eq!(fwd_json["door_closed"], true);
            assert!(fwd_json["msg_id"].as_str().unwrap().len() == 32);

            // Owner NEVER auto-commits a forwarded request: declining (`n`) leaves it pending and
            // displays `@alice/alice-laptop` and `alice-phone [<fingerprint>]`!
            let mut owner_decline_io = ScriptedIo::new(&["n\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut owner_decline_io,
                ))
                .await
                .unwrap(),
                0
            );
            let a2_fp = crate::ops::format_device_fingerprint(&a2_sub.device_pubkey);
            assert!(
                owner_decline_io
                    .prompts
                    .contains("Requested by: @alice/alice-laptop (from directory)")
                    && owner_decline_io
                        .prompts
                        .contains(&format!("New device:   alice-phone [{a2_fp}]")),
                "owner approve prompt must show @handle/device and [fingerprint]:\n{}",
                owner_decline_io.prompts
            );
            assert_eq!(fx.mock.lock().unwrap().owner_envelopes.len(), 1);

            // Explicit owner `hogman approve` (`y`) commits Alice's second device to Layer-0 + directory!
            let mut owner_final_io = ScriptedIo::new(&["y\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut owner_final_io,
                ))
                .await
                .unwrap(),
                1
            );
            assert!(
                owner_final_io
                    .output
                    .contains("Approved device 'alice-phone' for 'alice' in pen 'farm'.")
            );

            // Alice's second device syncs cleanly with inherited handle `alice`.
            let mut a2_store = ClientStore::open(alice2_dir.path().to_path_buf()).unwrap();
            let a2_kc = open_device_keychains(alice2_dir.path()).unwrap();
            Box::pin(crate::ops::sync_pen_once(
                &mut a2_store,
                &a2_kc,
                "farm",
                None,
                false,
                true,
            ))
            .await
            .unwrap();
            let gid = a2_store.find_by_slug("farm").unwrap().group_id;
            let a2_dir = a2_store.get_pen(&gid).unwrap().directory.as_ref().unwrap();
            assert_eq!(a2_dir.members[&a2_sub.device_pubkey].handle, "alice");
            assert_eq!(
                a2_dir.members[&a2_sub.device_pubkey].device_name,
                "alice-phone"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn v0215_cli_approve_member_restore_warning_confirmation_cancel_expiry_and_exhausted() {
        Box::pin(async {
            use crate::ops::{
                cancel_restore_member, kick_devices, publish_directory, restore_member,
            };
            use crate::state::PendingMemberRestore;
            use hogman_dag::MAX_RETIRED_HANDLES;

            let fx = setup_local_pen_fixture().await;
            let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

            // Enable Phase-B identity on the fixture pen's initial owner profile.
            {
                let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
                let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
                let gid = o_store.find_by_slug("farm").unwrap().group_id;
                let mut dir = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
                for profile in dir.members.values_mut() {
                    profile.member_id = Some([0x01; 16]);
                }
                publish_directory(&mut o_store, &o_kc, "farm", dir, false, true)
                    .await
                    .unwrap();
            }

            // Open multi-drop JoinPen door.
            let mut open_io = ScriptedIo::new(&[]);
            let opened = Box::pin(run_pobox_open(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                Some("1h"),
                Some(20),
                false,
                &mut open_io,
            ))
            .await
            .unwrap();

            // 1. Enroll `carol`, record `carol_mid`, then kick her -> retires `("carol", carol_mid)`.
            let c1_dir = LocalTestDir::new("rest-c1");
            let mut c1_store = ClientStore::open(c1_dir.path().to_path_buf()).unwrap();
            let c1_kc = open_device_keychains(c1_dir.path()).unwrap();
            let c1_sub = Box::pin(crate::ops::pobox_door::submit_pobox_knock(
                &mut c1_store,
                &c1_kc,
                &client,
                &opened.door_key,
                "carol",
                "carol-old",
                true,
                true,
            ))
            .await
            .unwrap();
            let mut io_c1 = ScriptedIo::new(&["y\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut io_c1,
                ))
                .await
                .unwrap(),
                1
            );

            let carol_mid = {
                let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
                let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
                let gid = o_store.find_by_slug("farm").unwrap().group_id;
                let mid = o_store
                    .get_pen(&gid)
                    .unwrap()
                    .directory
                    .as_ref()
                    .unwrap()
                    .members[&c1_sub.device_pubkey]
                    .member_id
                    .expect("carol Phase-B member_id");
                kick_devices(&mut o_store, &o_kc, "farm", &[c1_sub.device_pubkey], true)
                    .await
                    .unwrap();
                fx.mock.lock().unwrap().directory_cbor = None;
                restore_member(&mut o_store, &o_kc, "farm", "carol", false, true)
                    .await
                    .unwrap();
                // Handle MUST remain inside `dir.retired_handles` while restore is pending!
                assert_eq!(
                    o_store
                        .get_pen(&gid)
                        .unwrap()
                        .directory
                        .as_ref()
                        .unwrap()
                        .retired_handles
                        .get("carol"),
                    Some(&mid)
                );
                mid
            };
            let carol_mid_hex = hex::encode(carol_mid);

            // 2. Returning `carol` knocks!
            let c2_dir = LocalTestDir::new("rest-c2");
            let mut c2_store = ClientStore::open(c2_dir.path().to_path_buf()).unwrap();
            let c2_kc = open_device_keychains(c2_dir.path()).unwrap();
            let c2_sub = Box::pin(crate::ops::pobox_door::submit_pobox_knock(
                &mut c2_store,
                &c2_kc,
                &client,
                &opened.door_key,
                "carol",
                "carol-new",
                true,
                true,
            ))
            .await
            .unwrap();

            // 2a. Wrong handle confirmation after SAS (`y`, then `"wrong"`) MUST fail closed (skip)!
            let mut io_wrong = ScriptedIo::new(&["y\n", "wrong\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut io_wrong,
                ))
                .await
                .unwrap(),
                0
            );
            let expected_warn = format!(
                "WARNING: This approval RESTORES @carol's original identity (member_id {carol_mid_hex}): they will inherit all app accounts keyed to @carol."
            );
            let warn_pos = io_wrong
                .prompts
                .find(&expected_warn)
                .unwrap_or_else(|| {
                    panic!(
                        "expected restore warning in prompts:\n{}",
                        io_wrong.prompts
                    )
                });
            let sas_pos = io_wrong
                .prompts
                .find("[y/N]")
                .expect("SAS prompt must appear");
            assert!(
                warn_pos < sas_pos,
                "restore warning MUST appear BEFORE SAS confirmation prompt:\n{}",
                io_wrong.prompts
            );
            assert!(
                io_wrong
                    .prompts
                    .contains("Restore handle confirmation mismatch"),
                "expected mismatch message:\n{}",
                io_wrong.prompts
            );

            // 2b. EOF at handle confirmation prompt MUST fail closed with an error!
            let mut io_eof = ScriptedIo::new(&["y\n"]);
            let eof_err = Box::pin(run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut io_eof,
            ))
            .await
            .expect_err("EOF at restore handle confirmation must fail closed");
            assert!(
                eof_err.to_string().contains("EOF"),
                "expected EOF error, got: {eof_err}"
            );

            // 2c. Valid confirmation (`y` + exact `"carol"`) succeeds -> atomically removes `"carol"`
            //     from `dir.retired_handles`, binds `carol_mid`, and deletes pending entry!
            let mut io_ok = ScriptedIo::new(&["y\n", "carol\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut io_ok,
                ))
                .await
                .unwrap(),
                1
            );
            {
                let o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
                let rec = o_store.find_by_slug("farm").unwrap();
                let dir = rec.directory.as_ref().unwrap();
                assert_eq!(dir.members[&c2_sub.device_pubkey].member_id, Some(carol_mid));
                assert!(!dir.retired_handles.contains_key("carol"));
                assert!(!rec.pending_restored_member_ids.contains_key("carol"));
            }

            // 3. Kick `carol` again -> authorize restore -> `--cancel` (`cancel_restore_member`)!
            //    Second `--cancel` errors cleanly; subsequent knock is refused as a retired handle!
            {
                let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
                let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
                kick_devices(&mut o_store, &o_kc, "farm", &[c2_sub.device_pubkey], true)
                    .await
                    .unwrap();
                fx.mock.lock().unwrap().directory_cbor = None;
                restore_member(&mut o_store, &o_kc, "farm", "carol", false, true)
                    .await
                    .unwrap();
                let cancelled = cancel_restore_member(&mut o_store, &o_kc, "farm", "carol")
                    .expect("cancel active restore must succeed");
                assert_eq!(cancelled.original_member_id, carol_mid_hex);
                let second_cancel = cancel_restore_member(&mut o_store, &o_kc, "farm", "carol")
                    .expect_err("second cancel with no pending restore must fail cleanly");
                assert!(second_cancel.to_string().contains("no pending restore"));
            }

            let c3_dir = LocalTestDir::new("rest-c3");
            let mut c3_store = ClientStore::open(c3_dir.path().to_path_buf()).unwrap();
            let c3_kc = open_device_keychains(c3_dir.path()).unwrap();
            let _c3_sub = Box::pin(crate::ops::pobox_door::submit_pobox_knock(
                &mut c3_store,
                &c3_kc,
                &client,
                &opened.door_key,
                "carol",
                "carol-after-cancel",
                true,
                true,
            ))
            .await
            .unwrap();
            let mut io_cancelled = ScriptedIo::new(&["y\n", "carol\n"]);
            let cancelled_err = Box::pin(run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut io_cancelled,
            ))
            .await
            .expect_err("knock after --cancel must be refused as retired handle");
            assert!(
                cancelled_err.to_string().contains("previously retired"),
                "unexpected cancelled knock error: {cancelled_err}"
            );

            // 4. Expired pending restore (`now_unix >= expires_at_unix`) -> pruned & fails closed!
            {
                let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
                let gid = o_store.find_by_slug("farm").unwrap().group_id;
                let now = unix_now_secs();
                o_store
                    .mutate_pen_atomic(&gid, |r| {
                        r.pending_restored_member_ids.insert(
                            "carol".to_owned(),
                            PendingMemberRestore {
                                member_id: carol_mid,
                                created_at_unix: now - 9 * 86_400,
                                expires_at_unix: now - 2 * 86_400,
                            },
                        );
                        Ok(())
                    })
                    .unwrap();
            }
            let mut io_expired = ScriptedIo::new(&["y\n", "carol\n"]);
            let expired_err = Box::pin(run_pobox_approve(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                None,
                false,
                &mut io_expired,
            ))
            .await
            .expect_err("expired pending restore must fail closed");
            assert!(
                expired_err.to_string().contains("expired")
                    && expired_err.to_string().contains("previously retired"),
                "unexpected expired restore error: {expired_err}"
            );
            {
                let o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
                assert!(
                    !o_store
                        .find_by_slug("farm")
                        .unwrap()
                        .pending_restored_member_ids
                        .contains_key("carol"),
                    "expired pending restore must be pruned"
                );
            }

            // 5. Active restore works even when `dir.handles_exhausted() == true` (512 retired handles + latch)!
            {
                let mut o_store = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
                let o_kc = open_device_keychains(fx.owner_dir.path()).unwrap();
                let rec = o_store.find_by_slug("farm").unwrap().clone();
                let mut dir = rec.directory.clone().unwrap();
                let mut idx = 0u16;
                while dir.retired_handles.len() < MAX_RETIRED_HANDLES {
                    idx += 1;
                    let mut mid = [0u8; 16];
                    mid[0..2].copy_from_slice(&idx.to_be_bytes());
                    mid[15] = 0x55;
                    dir.retired_handles.insert(format!("fill{idx:04}"), mid);
                }
                dir.handles_exhausted_at_unix = Some(1_780_000_000);
                crate::ops::publish_directory(&mut o_store, &o_kc, "farm", dir, false, true)
                    .await
                    .unwrap();
                restore_member(&mut o_store, &o_kc, "farm", "carol", false, true)
                    .await
                    .unwrap();
            }
            let mut io_exhausted = ScriptedIo::new(&["y\n", "carol\n"]);
            assert_eq!(
                Box::pin(run_pobox_approve(
                    fx.owner_dir.path(),
                    true,
                    false,
                    Some("farm"),
                    None,
                    false,
                    &mut io_exhausted,
                ))
                .await
                .unwrap(),
                1
            );
            let o_store_final = ClientStore::open(fx.owner_dir.path().to_path_buf()).unwrap();
            let dir_final = o_store_final
                .find_by_slug("farm")
                .unwrap()
                .directory
                .as_ref()
                .unwrap();
            assert_eq!(dir_final.retired_handles.len(), MAX_RETIRED_HANDLES - 1);
            assert_eq!(dir_final.handles_exhausted_at_unix, Some(1_780_000_000));
            assert!(!dir_final.retired_handles.contains_key("carol"));
        })
        .await;
    }
}
