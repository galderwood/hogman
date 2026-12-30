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
    ClientStore, HotKeychain, HotKeychainStore, OwnerKeyVault, OwnerKeyVaultStore,
    OwnerUnlockCache, delete_door_secret, list_door_index, load_door_secret, open_hot_keychain,
    open_owner_vault_readonly, open_owner_vault_with_cache,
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
    owner: &dyn OwnerKeyVaultStore,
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
    owner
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
    owner: &dyn OwnerKeyVaultStore,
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
    let Ok(info) = owner.inspect_owner_state(group_id) else {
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
    let hot = open_hot_keychain(state_dir)?;
    let owner =
        open_owner_vault_with_cache(state_dir, std::sync::Arc::new(OwnerUnlockCache::new()))?;
    let _ = sweep_expired_doors(&store, &hot)?;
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
            &owner,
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
            &hot,
            &owner,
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
                is_local_pen_owner(&store, &owner, opened.group_id),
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
    let hot = open_hot_keychain(state_dir)?;
    let owner = open_owner_vault_readonly(state_dir);
    let _ = sweep_expired_doors(&store, &hot)?;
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
            reconstruct_persisted_door(&store, &hot, rec.group_id, &door_id)?
        else {
            saw_missing_secret = true;
            continue;
        };
        if reconstructed.expires_at_unix <= unix_now_secs() {
            let _ = delete_door_secret(&store, &hot, &door_id);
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
                let _ = delete_door_secret(&store, &hot, &door_id);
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
        let open_cmd = if is_local_pen_owner(&store, &owner, rec.group_id) {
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
                is_local_pen_owner(&store, &owner, opened.group_id),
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
    hot: &dyn HotKeychainStore,
    group_id: hogman_dag::GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> bool {
    let Ok(master_seed) = load_or_init_master_seed(hot) else {
        return true;
    };
    let sk_member = derive_pen_transport_key(&master_seed, &group_id);
    let stored_opener = load_door_secret(hot, door_id)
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
    hot: &HotKeychain,
    owner: &OwnerKeyVault,
    group_id: hogman_dag::GroupId,
    door_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<(String, bool)> {
    let rec = store
        .get_pen(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen {} not found in local store", group_id.to_hex()))?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;
    let sk_opener = resolve_door_opener_key(hot, owner, rec.group_id, door_id)?;
    let closed =
        close_pobox_door(store, hot, &client, &sk_opener, &rec.group_id, door_id).await?;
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
    let hot = open_hot_keychain(state_dir)?;
    let owner =
        open_owner_vault_with_cache(state_dir, std::sync::Arc::new(OwnerUnlockCache::new()))?;
    let _ = sweep_expired_doors(&store, &hot)?;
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
        if door_close_may_need_owner_key(&hot, group_id, &door_id) {
            super::owner_unlock::reconcile_and_unlock_pen_record(
                &mut store,
                &owner,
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
                &hot,
                &owner,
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
        if door_close_may_need_owner_key(&hot, *gid, door_id) {
            super::owner_unlock::reconcile_and_unlock_pen_record(
                &mut store,
                &owner,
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
                &hot,
                &owner,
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
    let hot = open_hot_keychain(state_dir)?;
    let _ = sweep_expired_doors(&store, &hot)?;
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
        &hot,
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
        let master_seed = load_or_init_master_seed(&hot)?;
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
    hot: &dyn HotKeychainStore,
    rec: &crate::state::PenClientRecord,
    client: &RegistryClient,
    json: bool,
    door_id_hex: Option<&str>,
    io: &mut IO,
) -> anyhow::Result<usize> {
    let master_seed = load_or_init_master_seed(hot)?;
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
        let batch = fetch_and_verify_door_drops(hot, client, &sk_member, &door_id).await?;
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
            let handle = load_or_hydrate_directory(store, hot, &st, Some(client), &sk_member)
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
                forward_device_add_to_owner(store, hot, client, &sk_member, drop, true).await?;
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
    let hot = open_hot_keychain(state_dir)?;
    let owner =
        open_owner_vault_with_cache(state_dir, std::sync::Arc::new(OwnerUnlockCache::new()))?;
    let _ = sweep_expired_doors(&store, &hot)?;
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
    let owner_info = owner.inspect_owner_state(rec.group_id)?;
    owner_info.verify_custody_consistency(&rec.pen_slug, rec.owner_vault_sealed)?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;

    // Non-owner member device: inspect open `AddOwnDevice` doors, verify 6-digit SAS, and
    // forward to the pen owner's `hogman approve` queue without ever touching `HGO1`.
    // Boxed so `run_pobox_approve_with_password_file`'s async state machine does not merge both
    // owner and member frames onto the stack (important on Windows' 1 MiB default thread stack).
    if !has_local_active_or_pending_owner_key(&store, &owner, rec.group_id) {
        return Box::pin(run_pobox_member_approve_drops(
            &mut store,
            &hot,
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
    if !is_local_pen_owner(&store, &owner, rec.group_id) {
        super::owner_unlock::reconcile_and_unlock_pen_record(
            &mut store,
            &owner,
            rec.group_id,
            true,
            &pw_source,
        )?;
        let sk = load_owner_secret_key_opt(&owner, rec.group_id)?.ok_or_else(|| {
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
        if door_close_may_need_owner_key(&hot, rec.group_id, &door_id)
            && cached_sk_owner.is_none()
        {
            super::owner_unlock::reconcile_and_unlock_pen_record(
                &mut store,
                &owner,
                rec.group_id,
                true,
                &pw_source,
            )?;
            let sk = load_owner_secret_key_opt(&owner, rec.group_id)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "owner signing key not found for pen '{}'",
                    sanitize_cli_display(&rec.pen_slug)
                )
            })?;
            cached_sk_owner = Some(sk);
        }
        let sk_opener = resolve_door_opener_key(&hot, &owner, rec.group_id, &door_id)?;
        let batch = fetch_and_verify_door_drops(&hot, &client, &sk_opener, &door_id).await?;
        let (mut state, _) =
            sync_authority_state_from_registry(&mut store, &client, &sk_opener, &rec.group_id)
                .await?;
        let mut hydrated =
            load_or_hydrate_directory(&store, &hot, &state, Some(&client), &sk_opener).await?;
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
                                &owner,
                                rec.group_id,
                                true,
                                &pw_source,
                            )?;
                            let sk =
                                load_owner_secret_key_opt(&owner, rec.group_id)?.ok_or_else(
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
                            &hot,
                            &owner,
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
                            &owner,
                            rec.group_id,
                            true,
                            &pw_source,
                        )?;
                        let sk = load_owner_secret_key_opt(&owner, rec.group_id)?.ok_or_else(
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
                        &hot,
                        &owner,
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
                        &hot,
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
                            &hot,
                            &owner,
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
                        &hot,
                        &owner,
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
                        &hot,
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
            &owner,
            rec.group_id,
            true,
            &pw_source,
        )?;
        let sk = load_owner_secret_key_opt(&owner, rec.group_id)?.ok_or_else(|| {
            anyhow::anyhow!(
                "owner signing key not found for pen '{}'",
                sanitize_cli_display(&rec.pen_slug)
            )
        })?;
        cached_sk_owner = Some(sk);
    }
    let sk_owner = cached_sk_owner.as_ref().expect("unlocked");
    let req_batch =
        list_pobox_owner_requests(&mut store, &hot, &owner, &client, sk_owner, &rec.group_id)
            .await?;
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
            &hot,
            &owner,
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
    use std::sync::{Arc, Mutex};

    use hogman_dag::pobox::{DoorOpenPayload, KnockPayload, POBOX_VERSION};
    use hogman_dag::test_support::{DagFixture, TempStateDir};
    use hogman_dag::{
        AddDeviceOp, AuthorityState, DeviceKeyPop, DirectorySnapshot, Ed25519PublicKey,
        Ed25519SecretKey, Ed25519Signature, EntryHash, Gmk, GroupId, HybridKemKeyPair,
        HybridKemPublicKey, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg,
        SignedDirectorySnapshot, SignedLogEntry, UnsignedLogEntry, sign_device_pop,
        sign_pen_slug_binding, wrap_gmk,
    };
    use hogman_test_support::pobox_door_mock::{MockState, spawn_mock_registry};

    use super::*;
    use crate::cli::ScriptedIo;
    use crate::ops::pobox_door::{SubmittedKnock, submit_pobox_knock};
    use crate::state::{
        HotKeychain, OwnerKeyVault, OwnerKeyVaultStore, open_hot_keychain, open_owner_vault,
    };

    fn io_non_int(replies: &[&str]) -> ScriptedIo {
        ScriptedIo::non_interactive(replies.iter().copied())
    }

    fn io_int(replies: &[&str]) -> ScriptedIo {
        ScriptedIo::interactive(replies.iter().copied())
    }

    #[derive(Default)]
    struct KnockArgs<'a> {
        json: bool,
        positional: Option<&'a str>,
        from_stdin: bool,
        handle: Option<&'a str>,
        device_name: Option<&'a str>,
        wants_host: bool,
    }

    struct LocalPenFixture {
        owner_dir: TempStateDir,
        sk_owner: Ed25519SecretKey,
        registry_url: Url,
        mock: Arc<Mutex<MockState>>,
        _server: tokio::task::JoinHandle<()>,
    }

    async fn seed_pen_in_dir(
        state_dir: &Path,
        slug: &str,
    ) -> (Ed25519SecretKey, Url, Arc<Mutex<MockState>>, tokio::task::JoinHandle<()>) {
        let mut store = ClientStore::open(state_dir.to_path_buf()).unwrap();
        let hot = open_hot_keychain(state_dir).unwrap();
        let owner = open_owner_vault(state_dir).unwrap();
        let master_seed = load_or_init_master_seed(&hot).unwrap();

        let mut dag = DagFixture::new_pen_with_builder(
            slug,
            false,
            true,
            |gid| derive_pen_transport_key(&master_seed, gid),
            |dir, owner_sk, gid, dev_pk| {
                dir.allowed_relay_urls = vec!["https://relay.example".to_owned()];
                dir.pen_slug_binding =
                    Some(sign_pen_slug_binding(owner_sk, *gid, 1, slug).unwrap());
                dir.members.insert(
                    *dev_pk,
                    MemberProfile {
                        handle: "owner".to_owned(),
                        device_name: "owner-box".to_owned(),
                        member_id: None,
                    },
                );
            },
        );
        let signed_dir = dag.signed_directory();
        let mock = Arc::new(Mutex::new(MockState {
            entries: vec![(1, dag.genesis_entry().clone())],
            directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
            ..Default::default()
        }));
        let (registry_url, server) = spawn_mock_registry(Arc::clone(&mock)).await;

        let relay = Url::parse("https://relay.example").unwrap();
        let mut rec = crate::state::PenClientRecord::new_active(
            dag.group_id,
            dag.genesis_hash(),
            slug.to_owned(),
            crate::cli::DEFAULT_PEN_APEX.to_owned(),
            dag.initial_device_pk,
            dag.owner_pk,
            dag.rec_bundle.pk_recovery,
            1,
            1,
            1,
            dag.state.head_seq(),
            dag.state.head_hash(),
            registry_url.clone(),
            vec![relay.clone()],
            Some(dag.directory.clone()),
        );
        rec.owner_signed_relay_urls = vec![relay];
        rec.directory_seq = 1;
        rec.record_verified_authority_head(&dag.state);
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&dag.state).unwrap();
        crate::ops::store_owner_secret_key(&owner, dag.group_id, &dag.owner_sk).unwrap();
        crate::ops::store_owner_kem_keypair(&owner, dag.group_id, dag.owner_kem.as_ref().unwrap())
            .unwrap();
        crate::ops::store_pen_gmk(&hot, dag.group_id, &dag.gmk).unwrap();
        crate::ops::store_device_hybrid_kem(&hot, dag.group_id, &dag.initial_device_kem).unwrap();

        (dag.owner_sk, registry_url, mock, server)
    }

    async fn setup_local_pen_fixture() -> LocalPenFixture {
        let owner_dir = TempStateDir::new("knock-own");
        let (sk_owner, registry_url, mock, server) = seed_pen_in_dir(owner_dir.path(), "farm").await;
        LocalPenFixture {
            owner_dir,
            sk_owner,
            registry_url,
            mock,
            _server: server,
        }
    }

    fn sign_add_device_entry(
        state: &AuthorityState,
        sk_owner: &Ed25519SecretKey,
        gmk: &Gmk,
        device_pubkey: Ed25519PublicKey,
        device_ek: HybridKemPublicKey,
        device_pop: DeviceKeyPop,
        is_host: bool,
    ) -> SignedLogEntry {
        let gid = state.group_id();
        let wrap = wrap_gmk(
            gmk,
            &device_ek,
            &gid,
            state.owner_epoch(),
            state.gmk_epoch(),
            &device_pubkey,
        )
        .unwrap();
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey,
                device_key_alg: SigAlg::Ed25519,
                device_ek,
                device_pop,
                is_host,
                device_wrap: wrap,
            })),
        }
        .sign(sk_owner)
        .unwrap()
    }

    async fn open_on(
        dir: &Path,
        json: bool,
        pen: Option<&str>,
        ttl: Option<&str>,
        max_drops: Option<u8>,
        own_device: bool,
    ) -> anyhow::Result<(OpenedPoboxDoor, ScriptedIo)> {
        let mut io = io_non_int(&[]);
        let opened =
            Box::pin(run_pobox_open(dir, true, json, pen, ttl, max_drops, own_device, &mut io))
                .await?;
        Ok((opened, io))
    }

    async fn approve_on(
        dir: &Path,
        json: bool,
        no_auto_renew: bool,
        replies: &[&str],
    ) -> anyhow::Result<(usize, ScriptedIo)> {
        let mut io = io_non_int(replies);
        let n =
            Box::pin(run_pobox_approve(dir, true, json, Some("farm"), None, no_auto_renew, &mut io))
                .await?;
        Ok((n, io))
    }

    async fn knock_submit(
        dir: &Path,
        client: &RegistryClient,
        door_key: &str,
        handle: &str,
        dev_name: &str,
        wants_host: bool,
    ) -> SubmittedKnock {
        let mut store = ClientStore::open(dir.to_path_buf()).unwrap();
        let kc = open_hot_keychain(dir).unwrap();
        Box::pin(submit_pobox_knock(
            &mut store, &kc, client, door_key, handle, dev_name, wants_host, true,
        ))
        .await
        .unwrap()
    }

    async fn run_knock_test(
        dir: &Path,
        reg_url: &Url,
        args: KnockArgs<'_>,
        io: &mut ScriptedIo,
    ) -> anyhow::Result<(SubmittedKnock, KnockWaitOutcome)> {
        Box::pin(run_pobox_knock(
            dir,
            true,
            args.json,
            args.positional,
            args.from_stdin,
            args.handle,
            args.device_name,
            args.wants_host,
            true,  // --no-wait
            false, // auto_service_enabled
            Some(reg_url.clone()),
            None,
            None,
            io,
        ))
        .await
    }

    impl LocalPenFixture {
        fn client(&self) -> RegistryClient {
            RegistryClient::new(self.registry_url.clone(), true).unwrap()
        }

        fn store(&self) -> ClientStore {
            ClientStore::open(self.owner_dir.path().to_path_buf()).unwrap()
        }

        fn hot(&self) -> HotKeychain {
            open_hot_keychain(self.owner_dir.path()).unwrap()
        }

        fn owner(&self) -> OwnerKeyVault {
            open_owner_vault(self.owner_dir.path()).unwrap()
        }

        fn gid(&self) -> GroupId {
            self.store().find_by_slug("farm").unwrap().group_id
        }

        async fn open_join(&self, max_drops: u8) -> OpenedPoboxDoor {
            Box::pin(open_on(
                self.owner_dir.path(),
                true,
                Some("farm"),
                Some("10m"),
                Some(max_drops),
                false,
            ))
            .await
            .unwrap()
            .0
        }

        async fn open_own(&self) -> (OpenedPoboxDoor, ScriptedIo) {
            Box::pin(open_on(
                self.owner_dir.path(),
                false,
                Some("farm"),
                None,
                None,
                true,
            ))
            .await
            .unwrap()
        }

        async fn approve(&self, json: bool, replies: &[&str]) -> anyhow::Result<(usize, ScriptedIo)> {
            Box::pin(approve_on(self.owner_dir.path(), json, false, replies)).await
        }

        async fn enroll_member_on_door(
            &self,
            label: &str,
            door_key: &str,
            handle: &str,
            dev_name: &str,
        ) -> (TempStateDir, SubmittedKnock) {
            let dir = TempStateDir::new(label);
            let client = self.client();
            let sub =
                Box::pin(knock_submit(dir.path(), &client, door_key, handle, dev_name, false)).await;
            let (n, _) = Box::pin(self.approve(false, &["y\n"])).await.unwrap();
            assert_eq!(n, 1);
            let mut store = ClientStore::open(dir.path().to_path_buf()).unwrap();
            let hot = open_hot_keychain(dir.path()).unwrap();
            let owner = open_owner_vault(dir.path()).unwrap();
            Box::pin(crate::ops::sync_pen_once(
                &mut store, &hot, &owner, "farm", None, false, true,
            ))
                .await
                .unwrap();
            (dir, sub)
        }

        async fn put_signed_dir(
            &self,
            store: &mut ClientStore,
            st: &AuthorityState,
            gmk: &Gmk,
            dir: DirectorySnapshot,
        ) {
            let gid = st.group_id();
            let seq = store.get_pen(&gid).unwrap().directory_seq + 1;
            let signed = SignedDirectorySnapshot::sign(
                &self.sk_owner,
                gid,
                st.owner_epoch(),
                st.gmk_epoch(),
                seq,
                gmk,
                &dir,
            )
            .unwrap();
            self.client()
                .put_directory(&gid, &self.sk_owner, &signed.to_canonical_cbor().unwrap())
                .await
                .unwrap();
            store
                .mutate_pen_atomic(&gid, |r| {
                    r.directory = Some(dir);
                    r.directory_seq = seq;
                    Ok(())
                })
                .unwrap();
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
        assert!(prompt_sas_confirm(&mut io_non_int(&["y\n"])).is_ok());
        assert!(prompt_sas_confirm(&mut io_non_int(&["YES\n"])).is_ok());
        assert!(prompt_sas_confirm(&mut io_non_int(&["n\n"])).is_err());
        assert!(prompt_sas_confirm(&mut io_non_int(&["\n"])).is_err());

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

        assert!(prompt_confirm_server(&mut io_non_int(&["server\n"]), &drop).is_err());
        assert_eq!(
            prompt_confirm_server(&mut io_non_int(&["SERVER\n"]), &drop).unwrap(),
            "SERVER"
        );
    }

    #[tokio::test]
    async fn approve_streams_past_max_drops_without_closing_and_acks_stale_or_invalid_drops() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();
        let opened = fx.open_join(2).await;
        let door_hex = hex::encode(opened.door_id);

        let j1_dir = TempStateDir::new("k-j1");
        let k1 = knock_submit(j1_dir.path(), &client, &opened.door_key, "bob", "bob-box", false).await;
        let j2_dir = TempStateDir::new("k-j2");
        let _k2 = knock_submit(j2_dir.path(), &client, &opened.door_key, "mallory", "mal-box", false).await;

        // Buffer is full (2/2): first run approves bob (`y`), skips mallory (`n`).
        let (count1, app_io1) = fx.approve(false, &["y", "n"]).await.unwrap();
        assert_eq!(count1, 1);
        assert!(app_io1.prompts().contains(&format!("Verify code: {}", k1.sas)));
        assert!(app_io1.outputs().contains("Approved 'bob'"));
        assert!(app_io1.prompts().contains("Skipped join request"));
        let kc = fx.hot();
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_some());
        assert_eq!(fx.mock.lock().unwrap().doors[&door_hex].1.len(), 1);

        // Submit 3rd drop (carol) into the freed slot (2/2 pending).
        let j3_dir = TempStateDir::new("k-j3");
        let k3 = knock_submit(j3_dir.path(), &client, &opened.door_key, "carol", "carol-box", false).await;

        let (count2, app_io2) = fx.approve(false, &["n", "yes"]).await.unwrap();
        assert_eq!(count2, 1);
        assert!(app_io2.prompts().contains(&format!("Verify code: {}", k3.sas)));
        assert!(app_io2.outputs().contains("Approved 'carol'"));
        assert!(!app_io2.outputs().contains("Approved 'bob'"));
        assert!(
            load_door_secret(&kc, &opened.door_id).unwrap().is_some(),
            "multi-device door (max_drops=2) must NOT auto-close"
        );
        assert!(fx.mock.lock().unwrap().close_calls.is_empty());

        // Submit 4th drop (dave) proving > max_drops (2) can stream through the same door!
        let j4_dir = TempStateDir::new("k-j4");
        let _k4 = knock_submit(j4_dir.path(), &client, &opened.door_key, "dave", "dave-box", false).await;
        let (count3, app_io3) = fx.approve(false, &["n", "y"]).await.unwrap();
        assert_eq!(count3, 1);
        assert!(app_io3.outputs().contains("Approved 'dave'"));
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_some());

        // Inject an invalid raw drop alongside mallory -> run_pobox_approve acks the invalid drop.
        let invalid_raw = b"corrupt-drop-payload".to_vec();
        let invalid_id = hogman_dag::pobox::compute_door_drop_id(&invalid_raw);
        fx.mock.lock().unwrap().doors.get_mut(&door_hex).unwrap().1.push(invalid_raw);
        let (count4, _) = fx.approve(false, &["n"]).await.unwrap();
        assert_eq!(count4, 0);
        assert!(fx.mock.lock().unwrap().acked_door_drops.contains(&invalid_id));
        assert_eq!(fx.mock.lock().unwrap().doors[&door_hex].1.len(), 1);
    }

    #[tokio::test]
    async fn single_use_door_prints_single_use_and_auto_closes_on_approval() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();
        let (opened, open_io) =
            open_on(fx.owner_dir.path(), false, Some("farm"), Some("10m"), Some(1), false)
                .await
                .unwrap();
        assert_eq!(opened.max_drops, 1);
        assert!(
            open_io.outputs().contains("auto-closes in 10m, single-use"),
            "unexpected open output: {}",
            open_io.outputs()
        );

        let j_dir = TempStateDir::new("k-single");
        let _k = knock_submit(j_dir.path(), &client, &opened.door_key, "erin", "erin-box", false).await;

        fx.mock.lock().unwrap().event_log.clear();
        fx.mock.lock().unwrap().acked_door_drops.clear();
        let (count, _) = fx.approve(false, &["y"]).await.unwrap();
        assert_eq!(count, 1);
        assert!(load_door_secret(&fx.hot(), &opened.door_id).unwrap().is_none());
        let st = fx.mock.lock().unwrap();
        assert_eq!(st.close_calls, vec![hex::encode(opened.door_id)]);
        assert!(
            st.acked_door_drops.is_empty() && !st.event_log.contains(&"ack_door_drops"),
            "single-use max_drops=1 approval must close door directly without calling POST /drops/ack first: {:?}",
            st.event_log
        );
        assert_eq!(st.event_log, vec!["append_entry", "put_directory", "close_door"]);
    }

    #[tokio::test]
    async fn approve_owner_handle_collision_warns_requires_confirm_and_forces_non_host() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();
        let opened = fx.open_join(5).await;

        let j_dir = TempStateDir::new("k-owncol");
        let k = knock_submit(j_dir.path(), &client, &opened.door_key, "owner", "owner-laptop", true).await;

        // Wrong OWNER-HANDLE confirmation skips drop.
        let (skipped, io_skip) = fx.approve(true, &["y", "nope"]).await.unwrap();
        assert_eq!(skipped, 0);
        assert!(io_skip.prompts().contains(&format!("Verify code: {}", k.sas)));
        assert!(io_skip.prompts().contains("WARNING"));
        assert!(io_skip.prompts().contains("OWNER-HANDLE"));
        assert!(!io_skip.prompts().contains("Type SERVER"));

        // Exact OWNER-HANDLE approves with is_host == false (SERVER prompt never shown).
        let (ok, io_ok) = fx.approve(true, &["y", "OWNER-HANDLE"]).await.unwrap();
        assert_eq!(ok, 1);
        assert!(!io_ok.prompts().contains("Type SERVER"));
        let approved: serde_json::Value = serde_json::from_str(io_ok.outputs()).unwrap();
        assert_eq!(approved["is_host"], false);
        assert_eq!(approved["handle"], "owner");
        assert_eq!(approved["sas"], k.sas);
    }

    #[tokio::test]
    async fn close_pobox_door_wipes_local_secret_and_closes_remote() {
        let fx = setup_local_pen_fixture().await;
        let opened = fx.open_join(5).await;
        let door_hex = hex::encode(opened.door_id);
        let kc = fx.hot();
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_some());

        let mut close_io = io_non_int(&[]);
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
        let v: serde_json::Value = serde_json::from_str(close_io.outputs()).unwrap();
        assert_eq!(v["closed"], true);
        assert_eq!(v["door_id"], door_hex);
        assert_eq!(fx.sk_owner.public_key(), fx.sk_owner.public_key());
    }

    #[tokio::test]
    async fn knock_json_emits_sas_to_stderr_before_polling_and_supports_no_wait() {
        let fx = setup_local_pen_fixture().await;
        let opened = fx.open_join(5).await;

        fx.mock.lock().unwrap().probe_calls = 0;
        let joiner_dir = TempStateDir::new("k-nowait");
        let mut knock_io = io_non_int(&[&format!("  {}  \n", &*opened.door_key)]);
        let (submitted, outcome) = run_knock_test(
            joiner_dir.path(),
            &fx.registry_url,
            KnockArgs {
                json: true,
                from_stdin: true,
                handle: Some("dave"),
                device_name: Some("dave-box"),
                ..Default::default()
            },
            &mut knock_io,
        )
        .await
        .unwrap();
        assert_eq!(outcome, KnockWaitOutcome::TimedOut);
        assert!(knock_io.prompts().contains(&format!("Verification code: {}\n", submitted.sas)));
        let parsed: serde_json::Value = serde_json::from_str(knock_io.outputs()).unwrap();
        assert_eq!(parsed["outcome"], "waiting_for_approval");
        assert_eq!(parsed["sas"], submitted.sas);
        assert_eq!(parsed["device_pubkey"], submitted.device_pubkey.to_hex());
        assert_eq!(fx.mock.lock().unwrap().probe_calls, 0);
    }

    #[tokio::test]
    async fn approve_backfill_refusal_skips_instead_of_aborting_remaining_drops() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();
        let opened = fx.open_join(5).await;

        let j1_dir = TempStateDir::new("k-bf1");
        let k1 = knock_submit(j1_dir.path(), &client, &opened.door_key, "alice", "alice-bad", false).await;

        let mut owner_store = fx.store();
        let owner_kc = fx.hot();
        let gid = fx.gid();
        let gmk = crate::ops::load_pen_gmk(&owner_kc, gid).unwrap().unwrap();
        let mut state = owner_store.load_pen_authority_log(&gid).unwrap().unwrap();

        let alice_real_sk = Ed25519SecretKey::generate().unwrap();
        let alice_real_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let alice_real_pop = sign_device_pop(&alice_real_sk, &gid, &alice_real_ek).unwrap();
        let add_real = sign_add_device_entry(
            &state,
            &fx.sk_owner,
            &gmk,
            alice_real_sk.public_key(),
            alice_real_ek,
            alice_real_pop,
            false,
        );
        state.apply_entry(add_real.clone(), None).unwrap();

        let batch = fetch_and_verify_door_drops(&owner_kc, &client, &fx.sk_owner, &opened.door_id)
            .await
            .unwrap();
        let drop1 = &batch.drops[0];
        let add_k1 = sign_add_device_entry(
            &state,
            &fx.sk_owner,
            &gmk,
            k1.device_pubkey,
            drop1.knock.ek_device.clone(),
            drop1.knock.device_pop,
            false,
        );
        state.apply_entry(add_k1.clone(), None).unwrap();
        owner_store.save_pen_authority_log(&state).unwrap();

        let mut dir_snap = owner_store.list_pens()[0].directory.clone().unwrap();
        dir_snap.members.insert(
            alice_real_sk.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-real".to_owned(),
                member_id: None,
            },
        );
        let signed_dir =
            SignedDirectorySnapshot::sign(&fx.sk_owner, gid, 1, 1, 2, &gmk, &dir_snap).unwrap();
        {
            let mut m = fx.mock.lock().unwrap();
            m.entries.push((add_real.body.seq, add_real));
            m.entries.push((add_k1.body.seq, add_k1));
            m.directory_cbor = Some(signed_dir.to_canonical_cbor().unwrap());
        }

        let j2_dir = TempStateDir::new("k-bf2");
        let k2 = knock_submit(j2_dir.path(), &client, &opened.door_key, "carol", "carol-box", false).await;

        let (approved, app_io) = fx.approve(false, &["y"]).await.unwrap();
        assert!(app_io.prompts().contains(&format!("Verify code: {}", k2.sas)));
        assert_eq!(approved, 1);
        assert!(app_io.prompts().contains("skipping directory backfill"));
        assert!(app_io.outputs().contains("Approved 'carol'"));
    }

    #[tokio::test]
    async fn approve_owner_handle_crash_backfill_recovers_after_fresh_confirmation() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();
        let opened = fx.open_join(5).await;

        let j_dir = TempStateDir::new("k-ownbf");
        let k = knock_submit(j_dir.path(), &client, &opened.door_key, "owner", "owner-laptop", false).await;

        let mut owner_store = fx.store();
        let owner_kc = fx.hot();
        let gid = fx.gid();
        let gmk = crate::ops::load_pen_gmk(&owner_kc, gid).unwrap().unwrap();
        let mut state = owner_store.load_pen_authority_log(&gid).unwrap().unwrap();
        let batch = fetch_and_verify_door_drops(&owner_kc, &client, &fx.sk_owner, &opened.door_id)
            .await
            .unwrap();
        let drop = &batch.drops[0];
        let add_entry = sign_add_device_entry(
            &state,
            &fx.sk_owner,
            &gmk,
            k.device_pubkey,
            drop.knock.ek_device.clone(),
            drop.knock.device_pop,
            false,
        );
        state.apply_entry(add_entry.clone(), None).unwrap();
        owner_store.save_pen_authority_log(&state).unwrap();
        fx.mock.lock().unwrap().entries.push((add_entry.body.seq, add_entry));

        let (count_skip, io_skip) = fx.approve(false, &["nope"]).await.unwrap();
        assert_eq!(count_skip, 0);
        assert!(io_skip.prompts().contains("OWNER-HANDLE"));
        assert!(io_skip.prompts().contains("skipping backfill"));

        let (count_ok, io_ok) = fx.approve(false, &["OWNER-HANDLE"]).await.unwrap();
        assert_eq!(count_ok, 0);
        assert!(io_ok.outputs().contains("Backfilled directory entry for 'owner'"));

        let mut owner_store2 = fx.store();
        let state2 = owner_store2.load_pen_authority_log(&gid).unwrap().unwrap();
        let hydrated =
            load_or_hydrate_directory(&owner_store2, &owner_kc, &state2, Some(&client), &fx.sk_owner)
                .await
                .unwrap();
        let profile = hydrated.snapshot.members.get(&k.device_pubkey).unwrap();
        assert_eq!(profile.handle, "owner");
        assert_eq!(profile.device_name, "owner-laptop");
    }

    #[tokio::test]
    async fn open_defaults_to_1h_enforces_single_door_per_pen_and_reopens_after_close_or_expiry() {
        let fx = setup_local_pen_fixture().await;
        let before = unix_now_secs();
        let (opened, open_io) =
            open_on(fx.owner_dir.path(), false, Some("farm"), None, None, false).await.unwrap();
        assert!(
            opened.expires_at_unix >= before + 3_590 && opened.expires_at_unix <= before + 3_620,
            "default TTL must be 1h (3600s)"
        );
        assert_eq!(opened.max_drops, 100);
        assert!(open_io.outputs().contains("auto-closes in 1h, up to 100 pending"));
        assert!(open_io.outputs().contains("hogman close"));

        let err = open_on(fx.owner_dir.path(), false, Some("farm"), None, None, false)
            .await
            .expect_err("duplicate open must be rejected while door is live");
        assert!(err.to_string().contains("already has an open door"));

        fx.mock.lock().unwrap().doors.clear();
        let (reopened, _) =
            open_on(fx.owner_dir.path(), false, Some("farm"), None, None, false).await.unwrap();
        assert_ne!(reopened.door_id, opened.door_id);

        let mut bare_close_io = io_non_int(&[]);
        let closed = run_pobox_close(fx.owner_dir.path(), true, false, None, false, None, &mut bare_close_io)
            .await
            .unwrap();
        assert!(closed);
        assert!(bare_close_io.outputs().contains("Closed door for pen 'farm'"));
        assert!(fx.mock.lock().unwrap().doors.is_empty());
    }

    #[tokio::test]
    async fn bare_close_with_multiple_open_pens_prompts_interactively_and_fails_closed_otherwise() {
        let fx = setup_local_pen_fixture().await;
        let (_, _, mock_alpha, srv_alpha) = seed_pen_in_dir(fx.owner_dir.path(), "alpha").await;
        let (_, _, mock_zebra, srv_zebra) = seed_pen_in_dir(fx.owner_dir.path(), "zebra").await;

        for slug in ["alpha", "farm", "zebra"] {
            open_on(fx.owner_dir.path(), false, Some(slug), Some("1h"), None, false).await.unwrap();
        }

        // 1. Non-interactive bare `hogman close` fails closed listing all 3 pens.
        let err = run_pobox_close(fx.owner_dir.path(), true, false, None, false, None, &mut io_non_int(&[]))
            .await
            .expect_err("non-interactive bare close with 3 open pens must fail");
        let msg = err.to_string();
        assert!(msg.contains("alpha") && msg.contains("farm") && msg.contains("zebra"));
        assert!(msg.contains("--pen") && msg.contains("--all"));

        // 2. Interactive Enter cancels cleanly without closing any door.
        let mut cancel_io = io_int(&["\n"]);
        assert!(!run_pobox_close(fx.owner_dir.path(), true, false, None, false, None, &mut cancel_io).await.unwrap());
        assert!(cancel_io.prompts().contains("1) alpha"));
        assert!(cancel_io.prompts().contains("2) farm"));
        assert!(cancel_io.prompts().contains("3) zebra"));
        assert!(cancel_io.outputs().contains("Canceled."));
        assert_eq!(mock_alpha.lock().unwrap().doors.len(), 1);
        assert_eq!(fx.mock.lock().unwrap().doors.len(), 1);
        assert_eq!(mock_zebra.lock().unwrap().doors.len(), 1);

        // 3. Interactive choice "2" closes ONLY `farm`.
        let mut pick2_io = io_int(&["2\n"]);
        assert!(run_pobox_close(fx.owner_dir.path(), true, false, None, false, None, &mut pick2_io).await.unwrap());
        assert!(pick2_io.outputs().contains("Closed door for pen 'farm'"));
        assert_eq!(mock_alpha.lock().unwrap().doors.len(), 1);
        assert!(fx.mock.lock().unwrap().doors.is_empty());
        assert_eq!(mock_zebra.lock().unwrap().doors.len(), 1);

        // 4. Interactive choice "a" closes BOTH remaining pens (`alpha` and `zebra`).
        let mut all_io = io_int(&["a\n"]);
        assert!(run_pobox_close(fx.owner_dir.path(), true, false, None, false, None, &mut all_io).await.unwrap());
        assert!(mock_alpha.lock().unwrap().doors.is_empty());
        assert!(mock_zebra.lock().unwrap().doors.is_empty());

        // 5. Bare `hogman close` with 0 open doors prints "No open doors.".
        let mut empty_io = io_int(&[]);
        assert!(!run_pobox_close(fx.owner_dir.path(), true, false, None, false, None, &mut empty_io).await.unwrap());
        assert!(empty_io.outputs().contains("No open doors."));

        srv_alpha.abort();
        srv_zebra.abort();
    }

    #[tokio::test]
    async fn non_owner_open_defaults_to_add_own_single_use_and_device_add_acks_bad_drops() {
        use hogman_dag::pobox::{
            compute_door_drop_id, parse_door_key, seal_door_drop, verify_door_payload_bytes,
        };

        let fx = setup_local_pen_fixture().await;
        let client = fx.client();

        // Provision an active non-owner member (`alice`) on the same pen.
        let member_dir = TempStateDir::new("k-memadd");
        let mut member_store = ClientStore::open(member_dir.path().to_path_buf()).unwrap();
        let member_kc = open_hot_keychain(member_dir.path()).unwrap();
        let mut owner_store = fx.store();
        let owner_kc = fx.hot();
        let owner_rec = owner_store.list_pens()[0].clone();
        let gid = owner_rec.group_id;
        let gmk = crate::ops::load_pen_gmk(&owner_kc, gid).unwrap().unwrap();
        let mut state = owner_store.load_pen_authority_log(&gid).unwrap().unwrap();

        let member_seed = load_or_init_master_seed(&member_kc).unwrap();
        let sk_alice = derive_pen_transport_key(&member_seed, &gid);
        let alice_kem = HybridKemKeyPair::generate().unwrap();
        let alice_ek = alice_kem.public_key().unwrap();
        let alice_pop = sign_device_pop(&sk_alice, &gid, &alice_ek).unwrap();
        let add_alice = sign_add_device_entry(
            &state,
            &fx.sk_owner,
            &gmk,
            sk_alice.public_key(),
            alice_ek,
            alice_pop,
            false,
        );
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
        let bare_err = open_on(member_dir.path(), false, Some("farm"), Some("10m"), None, false)
            .await
            .expect_err("bare open on non-owner must fail closed");
        assert_eq!(
            bare_err.to_string(),
            "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
        );

        // 2. Explicit `--max-drops 5` with `--own-device` MUST fail closed.
        let err = open_on(member_dir.path(), false, Some("farm"), Some("10m"), Some(5), true)
            .await
            .expect_err("non-owner explicit --max-drops 5 on --own-device must fail closed");
        assert!(err.to_string().contains("AddOwnDevice doors only support max_drops = 1"));

        // 3. Omitting `--max-drops` (`None`) with `--own-device` resolves `AddOwnDevice` with `max_drops = 1`!
        let (opened, open_io) =
            open_on(member_dir.path(), false, Some("farm"), Some("10m"), None, true).await.unwrap();
        assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
        assert_eq!(opened.max_drops, 1);
        assert!(open_io.outputs().contains("single-use"));
        let door_hex = hex::encode(opened.door_id);

        // 4. Inject corrupt drop wedging the 1/1 slot -> non-owner `run_pobox_approve` acks it cleanly!
        let junk = b"tampered-add-own-drop".to_vec();
        let junk_id = compute_door_drop_id(&junk);
        fx.mock.lock().unwrap().doors.get_mut(&door_hex).unwrap().1.push(junk);

        let (fwd1, _) = approve_on(member_dir.path(), false, false, &[]).await.unwrap();
        assert_eq!(fwd1, 0);
        assert!(fx.mock.lock().unwrap().acked_door_drops.contains(&junk_id));
        assert!(
            fx.mock.lock().unwrap().doors[&door_hex].1.is_empty(),
            "corrupt drop on 1/1 AddOwnDevice door must be acked to un-wedge the slot"
        );

        // 5. Inject a validly sealed drop from an already-active device (`sk_alice`) -> acked & un-wedged!
        let (parsed_door_id, payload_pin, door_secret) = parse_door_key(&opened.door_key).unwrap();
        let door_cbor = fx.mock.lock().unwrap().doors[&door_hex].0.clone();
        let door_payload =
            verify_door_payload_bytes(&door_cbor, &parsed_door_id, &payload_pin).unwrap();
        let active_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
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
        fx.mock.lock().unwrap().doors.get_mut(&door_hex).unwrap().1.push(sealed_active);

        let (fwd2, dev_add_io2) = approve_on(member_dir.path(), false, false, &[]).await.unwrap();
        assert_eq!(fwd2, 0);
        assert!(dev_add_io2.prompts().contains("Skipping already-active device"));
        assert!(fx.mock.lock().unwrap().acked_door_drops.contains(&active_id));
        assert!(
            fx.mock.lock().unwrap().doors[&door_hex].1.is_empty(),
            "already-active drop on 1/1 AddOwnDevice door must be acked to un-wedge the slot"
        );

        // 6. Real device now knocks cleanly on the un-wedged 1/1 slot and forwards to owner via `hogman approve`!
        let phone_dir = TempStateDir::new("k-phone");
        let phone = knock_submit(
            phone_dir.path(),
            &client,
            &opened.door_key,
            RESERVED_OWN_DEVICE_HANDLE,
            "alice-phone",
            false,
        )
        .await;

        let (fwd_y, dev_add_io_bare_y) = approve_on(member_dir.path(), false, false, &["y"]).await.unwrap();
        assert_eq!(fwd_y, 0);
        assert!(
            dev_add_io_bare_y
                .prompts()
                .contains("Verification code mismatch; skipping own-device request.")
        );
        assert!(fx.mock.lock().unwrap().owner_envelopes.is_empty());

        let (fwd3, dev_add_io3) =
            approve_on(member_dir.path(), false, false, &[phone.sas.as_str()]).await.unwrap();
        assert_eq!(fwd3, 1);
        assert!(dev_add_io3.prompts().contains(&phone.sas));
        assert!(dev_add_io3.prompts().contains("Handle:      alice"));
        assert!(!dev_add_io3.prompts().contains("Handle:      own-device"));
        assert!(
            dev_add_io3
                .outputs()
                .contains("Forwarded device-add request for 'alice-phone' to the pen owner for approval in pen 'farm'.")
        );
        assert_eq!(fx.mock.lock().unwrap().owner_envelopes.len(), 1);
    }

    #[tokio::test]
    async fn open_show_prints_existing_door_key_human_and_json_without_creating_second_door() {
        let fx = setup_local_pen_fixture().await;

        let err = run_pobox_open_show(fx.owner_dir.path(), true, false, Some("farm"), &mut io_non_int(&[]))
            .await
            .expect_err("open --show must fail when no door is open");
        assert!(err.to_string().contains("no open door for pen 'farm'"));

        let (opened, _) =
            open_on(fx.owner_dir.path(), false, Some("farm"), None, None, false).await.unwrap();
        assert_eq!(fx.mock.lock().unwrap().doors.len(), 1);

        let dup_err = open_on(fx.owner_dir.path(), false, Some("farm"), None, None, false)
            .await
            .expect_err("duplicate open must fail");
        assert!(dup_err.to_string().contains("hogman open --show --pen farm"));
        assert!(dup_err.to_string().contains("hogman close --pen farm"));

        let mut show_human_io = io_non_int(&[]);
        let shown_human =
            run_pobox_open_show(fx.owner_dir.path(), true, false, Some("farm"), &mut show_human_io)
                .await
                .unwrap();
        assert_eq!(shown_human.door_id, opened.door_id);
        assert_eq!(*shown_human.door_key, *opened.door_key);
        assert!(show_human_io.outputs().contains(&*opened.door_key));
        assert!(show_human_io.outputs().contains("has an open door"));
        assert_eq!(fx.mock.lock().unwrap().doors.len(), 1);

        let mut show_json_io = io_non_int(&[]);
        let shown_json =
            run_pobox_open_show(fx.owner_dir.path(), true, true, Some("farm"), &mut show_json_io)
                .await
                .unwrap();
        assert_eq!(shown_json.door_id, opened.door_id);
        let parsed: serde_json::Value = serde_json::from_str(show_json_io.outputs()).unwrap();
        assert_eq!(parsed["door_id"], hex::encode(opened.door_id));
        assert_eq!(parsed["door_key"], opened.door_key.as_str());
        assert_eq!(parsed["qr_text"], opened.qr_text.as_str());
        assert_eq!(parsed["pen_slug"], "farm");
        assert_eq!(parsed["door_kind"], "join_pen");
        assert_eq!(parsed["max_drops"], 100);
        assert_eq!(fx.mock.lock().unwrap().doors.len(), 1);

        fx.mock.lock().unwrap().doors.clear();
        let gone_err = run_pobox_open_show(fx.owner_dir.path(), true, false, Some("farm"), &mut io_non_int(&[]))
            .await
            .expect_err("remotely closed door must fail cleanly");
        assert!(gone_err.to_string().contains("already closed or expired"));
        assert!(list_door_index(&fx.store()).unwrap().is_empty());
    }

    #[tokio::test]
    async fn step2a_knock_stdin_requires_handle_and_falls_back_to_default_device_name() {
        let fx = setup_local_pen_fixture().await;
        let opened = fx.open_join(5).await;

        let joiner_err_dir = TempStateDir::new("k-nohdl");
        let err = run_knock_test(
            joiner_err_dir.path(),
            &fx.registry_url,
            KnockArgs {
                json: true,
                from_stdin: true,
                ..Default::default()
            },
            &mut io_non_int(&[opened.door_key.as_str()]),
        )
        .await
        .expect_err("knock --stdin without --handle must fail fast");
        assert!(err.to_string().contains("--handle is required when using --stdin"), "unexpected: {err}");

        let joiner_ok_dir = TempStateDir::new("k-defdn");
        let _init_store = ClientStore::open(joiner_ok_dir.path().to_path_buf()).unwrap();
        let cfg = crate::config::HogmanConfig {
            device_name: Some("ci-worker-01".to_owned()),
            ..Default::default()
        };
        crate::config::save_config(joiner_ok_dir.path(), &cfg, true).unwrap();

        let mut ok_io = io_non_int(&[opened.door_key.as_str()]);
        let (submitted, outcome) = run_knock_test(
            joiner_ok_dir.path(),
            &fx.registry_url,
            KnockArgs {
                json: true,
                from_stdin: true,
                handle: Some("ci-bot"),
                ..Default::default()
            },
            &mut ok_io,
        )
        .await
        .unwrap();
        assert_eq!(outcome, KnockWaitOutcome::TimedOut);
        assert!(
            !ok_io.prompts().contains("Device name"),
            "non-interactive knock --stdin must not prompt for device name: {}",
            ok_io.prompts()
        );

        let batch = fetch_and_verify_door_drops(&fx.hot(), &fx.client(), &fx.sk_owner, &opened.door_id)
            .await
            .unwrap();
        assert_eq!(batch.drops.len(), 1);
        assert_eq!(batch.drops[0].knock.device_name, "ci-worker-01");
        assert_eq!(batch.drops[0].knock.pk_device, submitted.device_pubkey);
    }

    #[tokio::test]
    async fn step2a_approve_non_tty_eof_fails_closed_for_join_pen_and_device_add_requests() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();

        assert_eq!(fx.approve(false, &[]).await.unwrap().0, 0);

        let opened = fx.open_join(5).await;
        let alice_dir = TempStateDir::new("k-eof-a");
        let _k1 = knock_submit(alice_dir.path(), &client, &opened.door_key, "alice", "alice-laptop", false).await;

        let loop1_err = fx
            .approve(false, &[])
            .await
            .expect_err("approve on non-TTY EOF with pending JoinPen drop must return Err");
        assert!(
            loop1_err.to_string().contains("EOF") && loop1_err.to_string().contains("hogman approve"),
            "unexpected Loop 1 EOF error: {loop1_err}"
        );

        assert_eq!(fx.approve(false, &["y"]).await.unwrap().0, 1);
        let mut alice_store = ClientStore::open(alice_dir.path().to_path_buf()).unwrap();
        let alice_hot = open_hot_keychain(alice_dir.path()).unwrap();
        let alice_owner = open_owner_vault(alice_dir.path()).unwrap();
        crate::ops::sync_pen_once(
            &mut alice_store,
            &alice_hot,
            &alice_owner,
            "farm",
            None,
            false,
            true,
        )
            .await
            .unwrap();
        let (own_door, _) =
            open_on(alice_dir.path(), false, Some("farm"), Some("10m"), None, true).await.unwrap();

        let phone_dir = TempStateDir::new("k-eof-p");
        let phone_knock = knock_submit(
            phone_dir.path(),
            &client,
            &own_door.door_key,
            RESERVED_OWN_DEVICE_HANDLE,
            "alice-phone",
            false,
        )
        .await;

        let member_eof_err = approve_on(alice_dir.path(), false, false, &[])
            .await
            .expect_err("non-owner approve on non-TTY EOF with pending AddOwnDevice drop must fail closed");
        assert!(
            member_eof_err.to_string().contains("EOF")
                && member_eof_err.to_string().contains("hogman approve"),
            "unexpected member EOF error: {member_eof_err}"
        );

        assert_eq!(
            approve_on(alice_dir.path(), false, false, &[phone_knock.sas.as_str()])
                .await
                .unwrap()
                .0,
            1
        );

        let loop2_err = fx
            .approve(false, &[])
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

        let (opened, open_io) =
            open_on(fx.owner_dir.path(), false, Some("farm"), Some("10m"), Some(5), false)
                .await
                .unwrap();
        assert!(open_io.outputs().contains(
            "Pen 'farm' is now open to join requests (auto-closes in 10m, up to 5 pending)."
        ));
        assert!(open_io.outputs().contains("Send this door key to the person/device joining:\n\n  "));
        assert!(open_io.outputs().contains(&*opened.door_key));
        assert!(open_io.outputs().contains(
            "They run: hogman knock (paste the key at the prompt, then send you their 6-digit verify code)"
        ));
        assert!(open_io.outputs().contains(
            "You run:  hogman approve (or press 'a' in hogman vt100) to match the 6-digit code"
        ));
        assert!(open_io.outputs().contains("Close:    hogman close"));

        let mut show_io = io_non_int(&[]);
        run_pobox_open_show(fx.owner_dir.path(), true, false, Some("farm"), &mut show_io)
            .await
            .unwrap();
        assert!(show_io.outputs().contains("Pen 'farm' has an open door for join requests"));
        assert!(show_io.outputs().contains(
            "You run:  hogman approve (or press 'a' in hogman vt100) to match the 6-digit code"
        ));

        let (member_dir, _) = fx
            .enroll_member_on_door("k-handoff", &opened.door_key, "alice", "alice-box")
            .await;

        let (m_opened, m_open_io) =
            open_on(member_dir.path(), false, Some("farm"), Some("10m"), None, true).await.unwrap();
        assert_eq!(m_opened.door_kind, DoorKind::AddOwnDevice);
        assert!(m_open_io.outputs().contains(
            "Own-device door opened for pen 'farm' (single-use, auto-closes in 10m)."
        ));
        assert!(m_open_io.outputs().contains(
            "On your other device:  hogman knock --stdin  (paste key; no handle needed)"
        ));
        assert!(m_open_io.outputs().contains(
            "Back on this device:   hogman approve --pen farm  (verifies code & sends request to pen owner)"
        ));
        assert!(!m_open_io.outputs().contains("hogman device add"));
        assert!(!m_open_io.outputs().contains("hogman server enable"));

        let mut m_show_io = io_non_int(&[]);
        run_pobox_open_show(member_dir.path(), true, false, Some("farm"), &mut m_show_io)
            .await
            .unwrap();
        assert!(m_show_io.outputs().contains("Own-device door open for pen 'farm' (single-use,"));
        assert!(m_show_io.outputs().contains(
            "Back on this device:   hogman approve --pen farm  (verifies code & sends request to pen owner)"
        ));
        assert!(!m_show_io.outputs().contains("hogman device add"));
        assert!(!m_show_io.outputs().contains("hogman server enable"));
    }

    #[tokio::test]
    async fn approve_zero_pending_prints_contextual_hint_and_keeps_json_clean() {
        let fx = setup_local_pen_fixture().await;

        let (n1, no_door_io) = fx.approve(false, &[]).await.unwrap();
        assert_eq!(n1, 0);
        assert_eq!(
            no_door_io.outputs(),
            "No pending join requests for pen 'farm'.\nRun 'hogman open' to open a door.\n"
        );

        let (n2, no_door_json_io) = fx.approve(true, &[]).await.unwrap();
        assert_eq!(n2, 0);
        assert!(no_door_json_io.outputs().is_empty());

        let _opened = fx.open_join(5).await;

        let (n3, with_door_io) = fx.approve(false, &[]).await.unwrap();
        assert_eq!(n3, 0);
        assert_eq!(
            with_door_io.outputs(),
            "No pending join requests for pen 'farm'.\nRun 'hogman open --show' to view your active door key.\n"
        );

        let (n4, with_door_json_io) = fx.approve(true, &[]).await.unwrap();
        assert_eq!(n4, 0);
        assert!(with_door_json_io.outputs().is_empty());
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
        let opened = fx.open_join(5).await;

        let joiner_dir = TempStateDir::new("k-argv");
        let mut knock_io = io_non_int(&[]);
        let _ = run_knock_test(
            joiner_dir.path(),
            &fx.registry_url,
            KnockArgs {
                positional: Some(&opened.door_key),
                handle: Some("alice"),
                device_name: Some("alice-laptop"),
                ..Default::default()
            },
            &mut knock_io,
        )
        .await
        .unwrap();

        assert_eq!(
            knock_io.prompts(),
            "Tip: run 'hogman knock' without the key (or --stdin) to avoid shell history.\n"
        );
        assert!(!knock_io.prompts().contains("/proc"));
        assert!(!knock_io.prompts().contains("cmdline"));
        assert!(!knock_io.prompts().contains("Warning:"));
    }

    #[tokio::test]
    async fn knock_reuses_chosen_handle_and_device_name_on_second_pen_and_survives_readonly_config()
    {
        let fx1 = setup_local_pen_fixture().await;
        let fx2 = setup_local_pen_fixture().await;
        let door1 = fx1.open_join(5).await;
        let door2 = fx2.open_join(5).await;

        let joiner_dir = TempStateDir::new("k-reuse");

        let mut k1_io = io_int(&[&door1.door_key, "externaldev\n", "workstation-99\n"]);
        run_knock_test(joiner_dir.path(), &fx1.registry_url, KnockArgs::default(), &mut k1_io)
            .await
            .unwrap();

        let saved_cfg = load_config(joiner_dir.path(), true).unwrap();
        assert_eq!(saved_cfg.default_handle.as_deref(), Some("externaldev"));
        assert_eq!(saved_cfg.device_name.as_deref(), Some("workstation-99"));

        let mut k2_io = io_int(&[&door2.door_key, "\n", "\n"]);
        let (submitted2, _) =
            run_knock_test(joiner_dir.path(), &fx2.registry_url, KnockArgs::default(), &mut k2_io)
                .await
                .unwrap();

        assert!(k2_io.prompts().contains("Your handle [externaldev]: "), "prompts={}", k2_io.prompts());
        assert!(k2_io.prompts().contains("Device name [workstation-99]: "), "prompts={}", k2_io.prompts());

        let batch2 =
            fetch_and_verify_door_drops(&fx2.hot(), &fx2.client(), &fx2.sk_owner, &door2.door_id)
                .await
                .unwrap();
        assert_eq!(batch2.drops.len(), 1);
        assert_eq!(batch2.drops[0].knock.handle, "externaldev");
        assert_eq!(batch2.drops[0].knock.device_name, "workstation-99");
        assert_eq!(batch2.drops[0].knock.pk_device, submitted2.device_pubkey);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cfg_file = crate::config::config_path(joiner_dir.path());
            std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o400)).unwrap();

            let fx3 = setup_local_pen_fixture().await;
            let door3 = fx3.open_join(5).await;
            let mut k3_io = io_int(&[&door3.door_key, "otherdev\n", "other-box\n"]);
            run_knock_test(joiner_dir.path(), &fx3.registry_url, KnockArgs::default(), &mut k3_io)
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
        let opened = fx.open_join(5).await;

        let joiner_ok = TempStateDir::new("k-okkey");
        let mut ok_io = io_int(&[&opened.door_key, "alice\n", "alice-box\n"]);
        let _ = run_knock_test(joiner_ok.path(), &fx.registry_url, KnockArgs::default(), &mut ok_io)
            .await
            .unwrap();
        assert!(ok_io
            .prompts()
            .contains("Door key (hgd1....): ✓ Door key received (hgd1 format OK)\n"));
        assert!(!ok_io.prompts().contains(opened.door_key.as_str()));

        let joiner_json = TempStateDir::new("k-jkey");
        let mut json_io = io_int(&[&opened.door_key]);
        let _ = run_knock_test(
            joiner_json.path(),
            &fx.registry_url,
            KnockArgs {
                json: true,
                handle: Some("bob"),
                device_name: Some("bob-box"),
                ..Default::default()
            },
            &mut json_io,
        )
        .await
        .unwrap();
        assert!(!json_io.prompts().contains("Door key received"));

        let joiner_bad = TempStateDir::new("k-badkey");
        let bogus_secret = "not-a-valid-door-key-super-secret-value";
        let mut bad_io = io_int(&[bogus_secret, "carol\n", "carol-box\n"]);
        let err = run_knock_test(joiner_bad.path(), &fx.registry_url, KnockArgs::default(), &mut bad_io)
            .await
            .expect_err("malformed door key must fail immediately");
        assert!(err.to_string().contains("hgd1."));
        assert!(!err.to_string().contains(bogus_secret));
        assert!(!bad_io.prompts().contains("Your handle"));
        assert!(!bad_io.prompts().contains("Device name"));
        assert!(!bad_io.prompts().contains("Door key received"));
    }

    #[tokio::test]
    async fn owner_open_own_device_full_flow_with_locked_vault_knock_and_single_step_approve() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();
        let gid = fx.gid();

        // Seal the owner's `HGO1` vault with a password so it is strictly LOCKED on disk!
        let vault_pw = zeroize::Zeroizing::new("correct-horse-battery-staple".to_owned());
        let pw_file = fx.owner_dir.child("owner.pw");
        std::fs::write(&pw_file, format!("{}\n", &*vault_pw)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pw_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        {
            let mut store = fx.store();
            let owner = fx.owner();
            let sk_owner = crate::ops::load_owner_secret_key(&owner, gid).unwrap();
            let owner_kem = crate::ops::load_owner_kem_keypair(&owner, gid).unwrap();
            let sealed =
                crate::state::seal_active_hgo1_bundle(gid, &sk_owner, Some(&owner_kem), &vault_pw)
                    .unwrap();
            owner.write_sealed_active_owner_vault(gid, &sealed).unwrap();
            owner.wipe_legacy_plaintext_active_owner_files(gid).unwrap();
            store
                .mutate_pen_atomic(&gid, |rec| {
                    rec.owner_vault_sealed = true;
                    Ok(())
                })
                .unwrap();
        }

        // 1. `hogman open --own-device` with LOCKED HGO1 vault & NO password_file MUST SUCCEED!
        let (opened, open_io) = fx.open_own().await;
        assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
        assert_eq!(opened.max_drops, 1);
        assert!(open_io.outputs().contains(
            "Own-device door opened for pen 'farm' (single-use, auto-closes in 1h)."
        ));
        assert!(open_io.outputs().contains("Door key: hgd1."));
        assert!(open_io.outputs().contains(
            "On your other device:  hogman knock --stdin  (paste key; no handle needed)"
        ));
        assert!(open_io.outputs().contains("Back on this device:   hogman approve --pen farm"));
        assert!(open_io.outputs().contains(
            "To host on that box:   hogman server enable <handle> <device-name>  (after approval)"
        ));

        let mut show_io = io_non_int(&[]);
        run_pobox_open_show(fx.owner_dir.path(), true, false, Some("farm"), &mut show_io)
            .await
            .unwrap();
        assert!(show_io.outputs().contains("Back on this device:   hogman approve --pen farm"));
        let mut show_json_io = io_non_int(&[]);
        run_pobox_open_show(fx.owner_dir.path(), true, true, Some("farm"), &mut show_json_io)
            .await
            .unwrap();
        let show_json: serde_json::Value = serde_json::from_str(show_json_io.outputs()).unwrap();
        assert_eq!(show_json["own_device"], true);
        assert_eq!(show_json["door_kind"], "add_own_device");

        // 2. Second device knocks: --server and --handle rejected; interactive skips handle prompt.
        let second_dir = TempStateDir::new("k-own2");
        let _ = ClientStore::open(second_dir.path().to_path_buf()).unwrap();
        crate::config::save_config(
            second_dir.path(),
            &crate::config::HogmanConfig {
                default_handle: Some("existing-user".to_owned()),
                ..Default::default()
            },
            true,
        )
        .unwrap();

        let srv_err = run_knock_test(
            second_dir.path(),
            &fx.registry_url,
            KnockArgs {
                from_stdin: true,
                device_name: Some("owner-laptop"),
                wants_host: true,
                ..Default::default()
            },
            &mut io_non_int(&[opened.door_key.as_str()]),
        )
        .await
        .expect_err("knock --server on AddOwnDevice door must fail fast");
        assert_eq!(srv_err.to_string(), OWN_DEVICE_SERVER_FLAG_ERR);

        let handle_err = run_knock_test(
            second_dir.path(),
            &fx.registry_url,
            KnockArgs {
                from_stdin: true,
                handle: Some("alice"),
                device_name: Some("owner-laptop"),
                ..Default::default()
            },
            &mut io_non_int(&[opened.door_key.as_str()]),
        )
        .await
        .expect_err("knock --handle on AddOwnDevice door must fail fast");
        assert_eq!(handle_err.to_string(), OWN_DEVICE_HANDLE_FLAG_ERR);

        let mut knock_io = io_int(&[&opened.door_key, "owner-laptop\n"]);
        let (submitted, outcome) =
            run_knock_test(second_dir.path(), &fx.registry_url, KnockArgs::default(), &mut knock_io)
                .await
                .expect("interactive knock on own-device door must succeed without handle prompt");
        assert_eq!(outcome, KnockWaitOutcome::TimedOut);
        assert_eq!(submitted.door_kind, DoorKind::AddOwnDevice);
        assert_eq!(submitted.handle, RESERVED_OWN_DEVICE_HANDLE);
        assert_eq!(submitted.device_name, "owner-laptop");
        assert!(!knock_io.prompts().contains("Your handle"));
        assert!(knock_io.prompts().contains("Device name"));
        assert_eq!(
            crate::config::load_config(second_dir.path(), true)
                .unwrap()
                .default_handle
                .as_deref(),
            Some("existing-user")
        );

        // 3. Removed `hogman device add` subcommand is rejected cleanly by clap.
        assert!(
            <super::super::Cli as clap::Parser>::try_parse_from([
                "hogman", "device", "add", "--pen", "farm"
            ])
            .is_err()
        );

        // 4. `hogman approve --pen farm`: single-step owner approval with SAS ONLY + password_file.
        let mut approve_io = io_non_int(&["y\n"]);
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
        assert!(!approve_io.prompts().contains("OWNER-HANDLE"));
        assert!(approve_io.prompts().contains("Handle:      owner"));
        assert!(!approve_io.prompts().contains("Handle:      own-device"));
        assert!(
            approve_io.outputs().contains("desktop hosting enabled")
                && approve_io
                    .outputs()
                    .contains("To disable hosting on that device: hogman server disable owner owner-laptop")
        );
        assert!(client.pobox_get_door_payload(&opened.door_id).await.unwrap().is_none());
        assert!(fx.mock.lock().unwrap().owner_envelopes.is_empty());

        // 5. Sync second device: active, inherits owner handle, ZERO sk_owner, Phase-A preserved.
        let mut s_store = ClientStore::open(second_dir.path().to_path_buf()).unwrap();
        let s_hot = open_hot_keychain(second_dir.path()).unwrap();
        let s_owner = open_owner_vault(second_dir.path()).unwrap();
        crate::ops::sync_pen_once(&mut s_store, &s_hot, &s_owner, "farm", None, false, true)
            .await
            .unwrap();
        assert!(load_owner_secret_key_opt(&s_owner, gid).unwrap().is_none());
        let s_dir = s_store.get_pen(&gid).unwrap().directory.as_ref().expect("synced directory");
        let prof = s_dir.members.get(&submitted.device_pubkey).expect("second device in directory");
        assert_eq!(prof.handle, "owner");
        assert_eq!(prof.device_name, "owner-laptop");
        assert_eq!(prof.member_id, None, "Phase A must emit member_id = None");
        assert!(s_dir.retired_handles.is_empty());
        assert_eq!(s_dir.handles_exhausted_at_unix, None);
    }

    #[tokio::test]
    async fn owner_own_device_approve_defense_in_depth_rejects_retired_inherited_handle() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();
        let (opened, _) = fx.open_own().await;

        let second_dir = TempStateDir::new("k-retgrd");
        knock_submit(
            second_dir.path(),
            &client,
            &opened.door_key,
            RESERVED_OWN_DEVICE_HANDLE,
            "second-box",
            false,
        )
        .await;

        fx.mock.lock().unwrap().directory_cbor = None;
        let mut o_store = fx.store();
        let gid = fx.gid();
        let o_hot = fx.hot();
        let o_owner = fx.owner();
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

        let sk_owner = load_owner_secret_key_opt(&o_owner, gid).unwrap().unwrap();
        let sk_opener = resolve_door_opener_key(&o_hot, &o_owner, gid, &opened.door_id).unwrap();
        let batch = fetch_and_verify_door_drops(&o_hot, &client, &sk_opener, &opened.door_id)
            .await
            .unwrap();

        let err = approve_pobox_owner_own_device_drop(
            &mut o_store,
            &o_hot,
            &o_owner,
            &client,
            &sk_owner,
            &sk_opener,
            &batch.drops[0],
            true,
            false,
            false,
        )
        .await
        .expect_err("defense-in-depth retired_handles check must reject retired inherited handle");
        assert!(err.to_string().contains("marked retired"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn join_pen_init_and_rename_reject_reserved_own_device_handle_and_preserve_owner_guard() {
        let fx = setup_local_pen_fixture().await;
        let client = fx.client();

        // 1. `hogman member rename` rejects targeting `"own-device"`.
        {
            let mut o_store = fx.store();
            let err = crate::ops::rename_member(
                &mut o_store,
                &fx.hot(),
                &fx.owner(),
                "farm",
                "owner",
                "own-device",
                true,
                true,
            )
                    .await
                    .expect_err("member rename to 'own-device' must fail closed");
            assert!(err.to_string().contains("reserved"), "unexpected rename error: {err}");
        }

        // 2. `JoinPen` door rejects reserved `"own-device"` handle in knock, approve_pobox_join_drop, and run_pobox_approve.
        let opened = fx.open_join(5).await;
        assert_eq!(opened.door_kind, DoorKind::JoinPen);

        let j1_dir = TempStateDir::new("k-reshdl");
        let err = run_knock_test(
            j1_dir.path(),
            &fx.registry_url,
            KnockArgs {
                from_stdin: true,
                handle: Some("own-device"),
                device_name: Some("j1-box"),
                ..Default::default()
            },
            &mut io_non_int(&[opened.door_key.as_str()]),
        )
        .await
        .expect_err("JoinPen knock with handle 'own-device' must fail closed");
        assert!(err.to_string().contains("reserved"));

        // Craft raw hostile KnockPayload carrying handle = "own-device".
        let (door_id, pin, door_secret) = hogman_dag::pobox::parse_door_key(&opened.door_key).unwrap();
        let door_cbor = client.pobox_get_door_payload(&door_id).await.unwrap().unwrap();
        let door = hogman_dag::pobox::verify_door_payload_bytes(&door_cbor, &door_id, &pin).unwrap();
        let sk_rogue = Ed25519SecretKey::generate().unwrap();
        let ek_rogue = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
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
            sent_at_unix: unix_now_secs(),
            sig: Ed25519Signature([0u8; 64]),
        };
        rogue_knock.sign(&sk_rogue).unwrap();
        let sealed = hogman_dag::pobox::seal_door_drop(&door, &door_secret, &rogue_knock).unwrap();
        assert!(client.pobox_submit_door_drop(&door_id, &sealed.to_canonical_cbor().unwrap()).await.unwrap());

        {
            let mut o_store = fx.store();
            let o_hot = fx.hot();
            let o_owner = fx.owner();
            let sk_owner = load_owner_secret_key_opt(&o_owner, fx.gid()).unwrap().unwrap();
            let batch = fetch_and_verify_door_drops(&o_hot, &client, &sk_owner, &door_id).await.unwrap();
            let err = approve_pobox_join_drop(
                &mut o_store,
                &o_hot,
                &o_owner,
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

        let (n_skip, skip_io) = fx.approve(false, &[]).await.unwrap();
        assert_eq!(n_skip, 0);
        assert!(skip_io.prompts().contains("Skipping drop with invalid handle 'own-device'"));

        // 3. Non-owner `--own-device` still opens `AddOwnDevice` (1/1) cleanly.
        let (j2_dir, _) = fx
            .enroll_member_on_door("k-noown", &opened.door_key, "alice", "alice-box")
            .await;
        let (alice_door, alice_open_io) =
            open_on(j2_dir.path(), false, Some("farm"), Some("10m"), None, true)
                .await
                .expect("non-owner --own-device must succeed");
        assert_eq!(alice_door.door_kind, DoorKind::AddOwnDevice);
        assert_eq!(alice_door.max_drops, 1);
        assert!(alice_open_io.outputs().contains(
            "Back on this device:   hogman approve --pen farm  (verifies code & sends request to pen owner)"
        ));
    }

    #[tokio::test]
    async fn phase_b_fixture_guards_join_rename_and_allows_own_device_and_owner_lane() {
        use crate::ops::{load_verified_pen_gmk, rename_member};
        use hogman_dag::MEMBER_ID_LEN;

        Box::pin(async {
            let fx = setup_local_pen_fixture().await;
            let client = fx.client();

            let join_door = fx.open_join(10).await;
            let (alice1_dir, a1_knock) = fx
                .enroll_member_on_door("k-pba1", &join_door.door_key, "alice", "alice-laptop")
                .await;

            // Upgrade directory to Phase-B with member_ids, retired_handles, and exhaustion latch.
            let mid_owner = [0x11u8; MEMBER_ID_LEN];
            let mid_alice = [0x22u8; MEMBER_ID_LEN];
            let mid_legacy = [0x55u8; MEMBER_ID_LEN];

            let mut o_store = fx.store();
            let o_hot = fx.hot();
            let o_owner = fx.owner();
            let gid = fx.gid();
            let owner_dev_pk = o_store.get_pen(&gid).unwrap().device_pubkey;
            let (st, _) =
                sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                    .await
                    .unwrap();
            let gmk1 = load_verified_pen_gmk(&o_hot, &st).unwrap();
            let mut pb_dir = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
            pb_dir.members.get_mut(&owner_dev_pk).unwrap().member_id = Some(mid_owner);
            pb_dir.members.get_mut(&a1_knock.device_pubkey).unwrap().member_id = Some(mid_alice);
            pb_dir.retired_handles.insert("legacy-retired".to_owned(), mid_legacy);
            pb_dir.handles_exhausted_at_unix = Some(1_775_000_000);
            pb_dir.validate_display_fields().unwrap();
            fx.put_signed_dir(&mut o_store, &st, &gmk1, pb_dir).await;

            // 1. JoinPen approve against handles-exhausted Phase-B MUST fail closed.
            let dave_dir = TempStateDir::new("k-pbdave");
            let _dave_knock =
                knock_submit(dave_dir.path(), &client, &join_door.door_key, "dave", "dave-box", false).await;
            let join_batch =
                fetch_and_verify_door_drops(&o_hot, &client, &fx.sk_owner, &join_door.door_id)
                    .await
                    .unwrap();
            let join_err = Box::pin(approve_pobox_join_drop(
                &mut o_store,
                &o_hot,
                &o_owner,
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
                    && join_err.to_string().contains("--clear-retired-handles")
            );
            Box::pin(close_pobox_door(
                &mut o_store,
                &o_hot,
                &client,
                &fx.sk_owner,
                &gid,
                &join_door.door_id,
            ))
            .await
            .unwrap();

            // 2. member rename against handles-exhausted Phase-B MUST fail closed.
            let rename_err = Box::pin(rename_member(
                &mut o_store,
                &o_hot,
                &o_owner,
                "farm",
                "alice",
                "alicia",
                false,
                true,
            ))
                    .await
                    .expect_err("member rename on exhausted Phase-B pen must fail closed");
            assert!(
                rename_err.to_string().contains("exhausted")
                    && rename_err.to_string().contains("--clear-retired-handles")
            );

            // 3. --own-device approve against Phase-B MUST succeed, inherit mid_owner, preserve latch!
            let (own_door, _) = fx.open_own().await;
            let own2_dir = TempStateDir::new("k-pbo2");
            let own2_knock = knock_submit(
                own2_dir.path(),
                &client,
                &own_door.door_key,
                RESERVED_OWN_DEVICE_HANDLE,
                "owner-laptop",
                false,
            )
            .await;
            assert_eq!(fx.approve(false, &["y\n"]).await.unwrap().0, 1);
            o_store.reload().unwrap();
            let dir_after_own = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
            assert_eq!(dir_after_own.members[&own2_knock.device_pubkey].handle, "owner");
            assert_eq!(dir_after_own.members[&own2_knock.device_pubkey].member_id, Some(mid_owner));
            assert_eq!(dir_after_own.retired_handles.get("legacy-retired"), Some(&mid_legacy));
            assert_eq!(dir_after_own.handles_exhausted_at_unix, Some(1_775_000_000));

            // 4. Owner-lane DeviceAddRequest from alice-laptop adding alice-tablet against Phase-B!
            let (a1_own_door, _) =
                open_on(alice1_dir.path(), false, Some("farm"), None, None, true).await.unwrap();
            let alice2_dir = TempStateDir::new("k-pba2");
            let a2_knock = knock_submit(
                alice2_dir.path(),
                &client,
                &a1_own_door.door_key,
                RESERVED_OWN_DEVICE_HANDLE,
                "alice-tablet",
                false,
            )
            .await;
            assert_eq!(
                approve_on(alice1_dir.path(), false, false, &[a2_knock.sas.as_str()])
                    .await
                    .unwrap()
                    .0,
                1
            );
            assert_eq!(fx.approve(false, &["y\n"]).await.unwrap().0, 1);
            o_store.reload().unwrap();
            let dir_after_a2 = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
            assert_eq!(dir_after_a2.members[&a2_knock.device_pubkey].handle, "alice");
            assert_eq!(dir_after_a2.members[&a2_knock.device_pubkey].member_id, Some(mid_alice));
            assert_eq!(dir_after_a2.retired_handles.get("legacy-retired"), Some(&mid_legacy));
            assert_eq!(dir_after_a2.handles_exhausted_at_unix, Some(1_775_000_000));
            dir_after_a2.validate_display_fields().unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn phase_b_fixture_kick_and_self_revoke_retire_handles_and_handle_512_cap() {
        use crate::ops::{kick_devices, load_verified_pen_gmk};
        use hogman_dag::{MAX_RETIRED_HANDLES, MEMBER_ID_LEN, SelfRevokeDeviceOp};

        let fx = setup_local_pen_fixture().await;
        let client = fx.client();
        let mut o_store = fx.store();
        let o_hot = fx.hot();
        let o_owner = fx.owner();
        let gid = fx.gid();
        let owner_dev_pk = o_store.get_pen(&gid).unwrap().device_pubkey;
        let (mut st, _) =
            sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                .await
                .unwrap();
        let gmk1 = load_verified_pen_gmk(&o_hot, &st).unwrap();

        let mid_owner = [0x11u8; MEMBER_ID_LEN];
        let mid_alice = [0x22u8; MEMBER_ID_LEN];
        let mid_bob = [0x33u8; MEMBER_ID_LEN];
        let mid_carol = [0x44u8; MEMBER_ID_LEN];
        let mid_legacy = [0x55u8; MEMBER_ID_LEN];

        let mut add_dev = |handle: &str, dev_name: &str, mid: [u8; MEMBER_ID_LEN]| {
            let sk = Ed25519SecretKey::generate().unwrap();
            let ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
            let pop = sign_device_pop(&sk, &gid, &ek).unwrap();
            let entry = sign_add_device_entry(&st, &fx.sk_owner, &gmk1, sk.public_key(), ek, pop, false);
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
        pb_dir.retired_handles.insert("legacy-retired".to_owned(), mid_legacy);
        pb_dir.validate_display_fields().unwrap();

        o_store.save_pen_authority_log(&st).unwrap();
        o_store
            .mutate_pen_atomic(&gid, |r| {
                r.record_verified_authority_head(&st);
                Ok(())
            })
            .unwrap();
        fx.put_signed_dir(&mut o_store, &st, &gmk1, pb_dir).await;

        // 1. Kick 1 of 2 devices for @alice: @alice stays active (NOT retired)!
        kick_devices(&mut o_store, &o_hot, &o_owner, "farm", &[a1_sk.public_key()], true)
            .await
            .expect("kick 1 of 2 alice devices must succeed");
        fx.mock.lock().unwrap().directory_cbor = None;
        o_store.reload().unwrap();
        let dir1 = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        assert!(!dir1.members.contains_key(&a1_sk.public_key()));
        assert!(dir1.members.contains_key(&a2_sk.public_key()));
        assert!(!dir1.retired_handles.contains_key("alice"));
        assert_eq!(dir1.retired_handles.get("legacy-retired"), Some(&mid_legacy));

        // 2. Bob self-revokes, then owner kicks alice's last device -> BOTH retired cleanly!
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
        client.append_entry(&bob_sk, &gid, &sr_entry, None, &[]).await.unwrap();

        kick_devices(&mut o_store, &o_hot, &o_owner, "farm", &[a2_sk.public_key()], true)
            .await
            .expect("kicking last alice device after bob self-revoke must succeed");
        o_store.reload().unwrap();
        let dir2 = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        assert_eq!(dir2.retired_handles.get("alice"), Some(&mid_alice));
        assert_eq!(dir2.retired_handles.get("bob"), Some(&mid_bob));
        assert_eq!(dir2.retired_handles.get("legacy-retired"), Some(&mid_legacy));
        assert_eq!(dir2.handles_exhausted_at_unix, None);

        // 3. Fill retired_handles to exact 512 cap, then kick carol -> revocation succeeds & latches!
        let (st_pre_cap, _) =
            sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                .await
                .unwrap();
        let gmk_cur = load_verified_pen_gmk(&o_hot, &st_pre_cap).unwrap();
        let mut cap_dir = dir2;
        let mut idx = 0usize;
        while cap_dir.retired_handles.len() < MAX_RETIRED_HANDLES {
            let mut id = [0u8; MEMBER_ID_LEN];
            id[0] = ((idx + 1) & 0xff) as u8;
            id[1] = (((idx + 1) >> 8) & 0xff) as u8;
            id[15] = 0x88;
            cap_dir.retired_handles.insert(format!("cap-filler-{idx:04}"), id);
            idx += 1;
        }
        fx.put_signed_dir(&mut o_store, &st_pre_cap, &gmk_cur, cap_dir).await;

        kick_devices(&mut o_store, &o_hot, &o_owner, "farm", &[carol_sk.public_key()], true)
            .await
            .expect("kicking last carol device at 512 retired_handles cap MUST still succeed");
        o_store.reload().unwrap();
        let dir3 = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        assert!(!dir3.members.contains_key(&carol_sk.public_key()));
        assert_eq!(dir3.retired_handles.len(), MAX_RETIRED_HANDLES);
        assert!(!dir3.retired_handles.contains_key("carol"));
        assert!(dir3.handles_exhausted_at_unix.is_some_and(|ts| ts > 0));
        dir3.validate_display_fields().unwrap();
    }

    #[tokio::test]
    async fn cli_own_device_backfill_requires_matching_typed_6_digit_sas_and_inherits_phase_b_member_id()
    {
        use crate::ops::load_verified_pen_gmk;
        use hogman_dag::MEMBER_ID_LEN;

        let fx = setup_local_pen_fixture().await;
        let client = fx.client();

        let mid_owner = [0xA5u8; MEMBER_ID_LEN];
        let mid_former = [0x5Au8; MEMBER_ID_LEN];
        let mut o_store = fx.store();
        let o_hot = fx.hot();
        let o_owner = fx.owner();
        let gid = fx.gid();
        let owner_dev_pk = o_store.get_pen(&gid).unwrap().device_pubkey;
        let (mut st, _) =
            sync_authority_state_from_registry(&mut o_store, &client, &fx.sk_owner, &gid)
                .await
                .unwrap();
        let gmk = load_verified_pen_gmk(&o_hot, &st).unwrap();

        let mut pb_dir = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        pb_dir.members.get_mut(&owner_dev_pk).unwrap().member_id = Some(mid_owner);
        pb_dir.retired_handles.insert("former".to_owned(), mid_former);
        fx.put_signed_dir(&mut o_store, &st, &gmk, pb_dir).await;

        let (opened, _) = fx.open_own().await;
        let second_dir = TempStateDir::new("k-clio2");
        let knocked = knock_submit(
            second_dir.path(),
            &client,
            &opened.door_key,
            RESERVED_OWN_DEVICE_HANDLE,
            "owner-backup",
            false,
        )
        .await;

        // Simulate crash between Layer-0 AddDevice and PUT /directory.
        let sk_opener = resolve_door_opener_key(&o_hot, &o_owner, gid, &opened.door_id).unwrap();
        let batch = fetch_and_verify_door_drops(&o_hot, &client, &sk_opener, &opened.door_id)
            .await
            .unwrap();
        let drop = &batch.drops[0];
        let add_entry = sign_add_device_entry(
            &st,
            &fx.sk_owner,
            &gmk,
            drop.knock.pk_device,
            drop.knock.ek_device.clone(),
            drop.knock.device_pop,
            false,
        );
        st.apply_entry(add_entry.clone(), None).unwrap();
        client.append_entry(&fx.sk_owner, &gid, &add_entry, None, &[]).await.unwrap();

        // 1. Direct backfill helper with sas_confirmed = false MUST fail closed.
        let mut hydrated =
            load_or_hydrate_directory(&o_store, &o_hot, &st, Some(&client), &fx.sk_owner)
                .await
                .unwrap();
        let unconfirmed_err = backfill_owner_own_device_directory_if_missing(
            &mut o_store,
            &o_hot,
            &o_owner,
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

        // 2. CLI with empty stdin (EOF) MUST fail closed.
        let mut eof_io = io_non_int(&[]);
        let eof_err =
            run_pobox_approve(fx.owner_dir.path(), true, false, Some("farm"), None, false, &mut eof_io)
                .await
                .expect_err("missing SAS (EOF) must fail closed on own-device backfill");
        assert!(eof_err.to_string().contains("EOF"));
        assert!(eof_io.prompts().contains(&format!("Verify code: {}", knocked.sas)));
        o_store.reload().unwrap();
        assert!(!o_store.get_pen(&gid).unwrap().directory.as_ref().unwrap().members.contains_key(&knocked.device_pubkey));

        // 3. CLI with bare "y" MUST NOT backfill!
        let (_, yes_io) = fx.approve(false, &["y\n"]).await.unwrap();
        assert!(yes_io.prompts().contains("Verification code mismatch"));
        o_store.reload().unwrap();
        assert!(!o_store.get_pen(&gid).unwrap().directory.as_ref().unwrap().members.contains_key(&knocked.device_pubkey));

        // 4. CLI with wrong 6-digit SAS MUST NOT backfill!
        let wrong_sas = if knocked.sas == "000-000" { "999-999\n" } else { "000-000\n" };
        let (_, wrong_io) = fx.approve(false, &[wrong_sas]).await.unwrap();
        assert!(wrong_io.prompts().contains("Verification code mismatch"));
        o_store.reload().unwrap();
        assert!(!o_store.get_pen(&gid).unwrap().directory.as_ref().unwrap().members.contains_key(&knocked.device_pubkey));

        // 5. CLI with exact matching 6-digit SAS MUST backfill & inherit Phase-B member_id!
        let good_line = format!("{}\n", knocked.sas);
        let (_, ok_io) = fx.approve(false, &[good_line.as_str()]).await.unwrap();
        assert!(ok_io.outputs().contains("Backfilled directory entry for 'owner' (owner-backup)."));

        o_store.reload().unwrap();
        let dir_after = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
        let prof = dir_after.members.get(&knocked.device_pubkey).expect("backfilled device present");
        assert_eq!(prof.handle, "owner");
        assert_eq!(prof.device_name, "owner-backup");
        assert_eq!(prof.member_id, Some(mid_owner));
        assert_eq!(dir_after.retired_handles.get("former"), Some(&mid_former));
        dir_after.validate_display_fields().unwrap();
    }

    #[tokio::test]
    async fn bare_open_on_non_owner_fails_closed_with_own_device_hint() {
        let fx = setup_local_pen_fixture().await;
        let join_door = fx.open_join(5).await;
        let (alice_dir, _) = fx
            .enroll_member_on_door("k-bareno", &join_door.door_key, "alice", "alice-laptop")
            .await;

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let counting_addr = listener.local_addr().unwrap();
        let hits_bg = Arc::clone(&hits);
        let counting_srv = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let mut a_store = ClientStore::open(alice_dir.path().to_path_buf()).unwrap();
        let gid = a_store.find_by_slug("farm").unwrap().group_id;
        let orig_url = a_store.get_pen(&gid).unwrap().registry_url.clone();
        a_store
            .mutate_pen_atomic(&gid, |r| {
                r.registry_url = Url::parse(&format!("http://{counting_addr}")).unwrap();
                Ok(())
            })
            .unwrap();

        let err = open_on(alice_dir.path(), false, Some("farm"), None, None, false)
            .await
            .expect_err("bare hogman open on non-owner must fail closed before network");
        assert_eq!(
            err.to_string(),
            "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        counting_srv.abort();

        a_store
            .mutate_pen_atomic(&gid, |r| {
                r.registry_url = Url::parse("http://127.0.0.1:1").unwrap();
                Ok(())
            })
            .unwrap();
        let dead_err = open_on(alice_dir.path(), false, Some("farm"), None, None, false)
            .await
            .expect_err("bare hogman open on non-owner with dead registry must still fail pre-network");
        assert_eq!(
            dead_err.to_string(),
            "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
        );

        a_store
            .mutate_pen_atomic(&gid, |r| {
                r.registry_url = orig_url;
                Ok(())
            })
            .unwrap();
        let show_err =
            run_pobox_open_show(alice_dir.path(), true, false, Some("farm"), &mut io_non_int(&[]))
                .await
                .expect_err("open --show with no open door must fail");
        assert!(show_err.to_string().contains("hogman open --own-device --pen farm"));
    }

    #[tokio::test]
    async fn unified_own_device_enrollment_e2e_for_both_owner_and_non_owner_member() {
        Box::pin(async {
            let fx = setup_local_pen_fixture().await;
            let join_door = fx.open_join(5).await;
            let (alice1_dir, _) = fx
                .enroll_member_on_door("k-unia1", &join_door.door_key, "alice", "alice-laptop")
                .await;

            run_pobox_close(
                fx.owner_dir.path(),
                true,
                false,
                Some("farm"),
                false,
                None,
                &mut io_non_int(&[]),
            )
            .await
            .unwrap();

            // Part A: Owner `open --own-device` -> `knock --stdin` -> `approve` (1-step direct commit).
            let (owner_own_door, owner_open_io) = fx.open_own().await;
            assert_eq!(owner_own_door.door_kind, DoorKind::AddOwnDevice);
            assert!(owner_open_io.outputs().contains(
                "Own-device door opened for pen 'farm' (single-use, auto-closes in 1h)."
            ));
            assert!(owner_open_io.outputs().contains("Back on this device:   hogman approve --pen farm\n"));
            assert!(owner_open_io.outputs().contains(
                "To host on that box:   hogman server enable <handle> <device-name>  (after approval)"
            ));

            let owner2_dir = TempStateDir::new("k-unio2");
            let (o2_sub, _) = run_knock_test(
                owner2_dir.path(),
                &fx.registry_url,
                KnockArgs {
                    from_stdin: true,
                    device_name: Some("owner-desktop"),
                    ..Default::default()
                },
                &mut io_non_int(&[owner_own_door.door_key.as_str()]),
            )
            .await
            .unwrap();
            assert_eq!(o2_sub.handle, RESERVED_OWN_DEVICE_HANDLE);

            assert_eq!(fx.approve(false, &["y\n"]).await.unwrap().0, 1);
            assert!(fx.mock.lock().unwrap().owner_envelopes.is_empty());

            // Part B: Non-owner member `approve` with 0 open doors (human + --json).
            let (n_em, empty_mem_io) = approve_on(alice1_dir.path(), false, true, &[]).await.unwrap();
            assert_eq!(n_em, 0);
            assert!(
                empty_mem_io.outputs().contains("No pending own-device requests for pen 'farm'.")
                    && empty_mem_io.outputs().contains("hogman open --own-device --pen farm")
            );
            let (n_emj, empty_mem_json_io) = approve_on(alice1_dir.path(), true, false, &[]).await.unwrap();
            assert_eq!(n_emj, 0);
            assert!(empty_mem_json_io.outputs().is_empty());

            // Part C: Non-owner `open --own-device` -> `knock --stdin` -> `approve --json` -> owner `approve`.
            let (a1_door, a1_open_io) =
                open_on(alice1_dir.path(), false, Some("farm"), None, None, true).await.unwrap();
            assert_eq!(a1_door.door_kind, DoorKind::AddOwnDevice);
            assert!(a1_open_io.outputs().contains(
                "Own-device door opened for pen 'farm' (single-use, auto-closes in 1h)."
            ));
            assert!(a1_open_io.outputs().contains(
                "Back on this device:   hogman approve --pen farm  (verifies code & sends request to pen owner)"
            ));
            assert!(!a1_open_io.outputs().contains("hogman server enable"));

            let (n_zd, a1_zero_drop_io) = approve_on(alice1_dir.path(), false, false, &[]).await.unwrap();
            assert_eq!(n_zd, 0);
            assert!(a1_zero_drop_io
                .outputs()
                .contains("Run 'hogman open --show' to view your active door key."));

            let alice2_dir = TempStateDir::new("k-unia2");
            let (a2_sub, _) = run_knock_test(
                alice2_dir.path(),
                &fx.registry_url,
                KnockArgs {
                    from_stdin: true,
                    device_name: Some("alice-phone"),
                    ..Default::default()
                },
                &mut io_non_int(&[a1_door.door_key.as_str()]),
            )
            .await
            .unwrap();
            assert_eq!(a2_sub.handle, RESERVED_OWN_DEVICE_HANDLE);

            // Non-owner `hogman approve` rejects bare `y` and wrong 6-digit SAS (and never touches HGO1).
            let fake_pw_file = alice1_dir.child("never-opened.pw");
            let mut a1_bare_y_io = io_non_int(&["y\n"]);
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
            assert!(a1_bare_y_io
                .prompts()
                .contains("Verification code mismatch; skipping own-device request."));
            assert!(fx.mock.lock().unwrap().owner_envelopes.is_empty());

            let wrong_sas = if a2_sub.sas == "000-000" { "999-999" } else { "000-000" };
            let mut a1_wrong_sas_io = io_non_int(&[wrong_sas]);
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

            // Exact typed 6-digit SAS (compact without dash) forwards cleanly!
            let compact_sas = a2_sub.sas.replace('-', "");
            let mut a1_fwd_json_io = io_non_int(&[compact_sas.as_str()]);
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
            assert!(a1_fwd_json_io.prompts().contains("Handle:      alice"));
            assert!(!a1_fwd_json_io.prompts().contains("Handle:      own-device"));
            let fwd_json: serde_json::Value =
                serde_json::from_str(a1_fwd_json_io.outputs()).expect("valid JSON output");
            assert_eq!(fwd_json["action"], "forwarded_to_owner");
            assert_eq!(fwd_json["pen_slug"], "farm");
            assert_eq!(fwd_json["device_name"], "alice-phone");
            assert_eq!(fwd_json["device_pubkey"], a2_sub.device_pubkey.to_hex());
            assert_eq!(fwd_json["door_closed"], true);
            assert_eq!(fwd_json["msg_id"].as_str().unwrap().len(), 32);

            // Owner declines (`n`) -> stays pending, displays @alice/alice-laptop and [fingerprint].
            let (n_dec, owner_decline_io) = fx.approve(false, &["n\n"]).await.unwrap();
            assert_eq!(n_dec, 0);
            let a2_fp = crate::ops::format_device_fingerprint(&a2_sub.device_pubkey);
            assert!(
                owner_decline_io
                    .prompts()
                    .contains("Requested by: @alice/alice-laptop (from directory)")
                    && owner_decline_io
                        .prompts()
                        .contains(&format!("New device:   alice-phone [{a2_fp}]"))
            );
            assert_eq!(fx.mock.lock().unwrap().owner_envelopes.len(), 1);

            // Explicit owner `hogman approve` (`y`) commits Alice's second device!
            let (n_fin, owner_final_io) = fx.approve(false, &["y\n"]).await.unwrap();
            assert_eq!(n_fin, 1);
            assert!(owner_final_io
                .outputs()
                .contains("Approved device 'alice-phone' for 'alice' in pen 'farm'."));

            let mut a2_store = ClientStore::open(alice2_dir.path().to_path_buf()).unwrap();
            let a2_hot = open_hot_keychain(alice2_dir.path()).unwrap();
            let a2_owner = open_owner_vault(alice2_dir.path()).unwrap();
            crate::ops::sync_pen_once(&mut a2_store, &a2_hot, &a2_owner, "farm", None, false, true)
                .await
                .unwrap();
            let gid = a2_store.find_by_slug("farm").unwrap().group_id;
            let a2_dir = a2_store.get_pen(&gid).unwrap().directory.as_ref().unwrap();
            assert_eq!(a2_dir.members[&a2_sub.device_pubkey].handle, "alice");
            assert_eq!(a2_dir.members[&a2_sub.device_pubkey].device_name, "alice-phone");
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
            let client = fx.client();

            {
                let mut o_store = fx.store();
                let gid = fx.gid();
                let mut dir = o_store.get_pen(&gid).unwrap().directory.clone().unwrap();
                for profile in dir.members.values_mut() {
                    profile.member_id = Some([0x01; 16]);
                }
                publish_directory(&mut o_store, &fx.hot(), &fx.owner(), "farm", dir, false, true)
                    .await
                    .unwrap();
            }

            let opened = open_on(fx.owner_dir.path(), false, Some("farm"), Some("1h"), Some(20), false)
                .await
                .unwrap()
                .0;

            // 1. Enroll `carol`, record `carol_mid`, then kick her -> retires `("carol", carol_mid)`.
            let c1_dir = TempStateDir::new("k-rc1");
            let c1_sub = knock_submit(c1_dir.path(), &client, &opened.door_key, "carol", "carol-old", true).await;
            assert_eq!(fx.approve(false, &["y\n"]).await.unwrap().0, 1);

            let carol_mid = {
                let mut o_store = fx.store();
                let o_hot = fx.hot();
                let o_owner = fx.owner();
                let gid = fx.gid();
                let mid = o_store.get_pen(&gid).unwrap().directory.as_ref().unwrap().members
                    [&c1_sub.device_pubkey]
                    .member_id
                    .expect("carol Phase-B member_id");
                kick_devices(&mut o_store, &o_hot, &o_owner, "farm", &[c1_sub.device_pubkey], true)
                    .await
                    .unwrap();
                fx.mock.lock().unwrap().directory_cbor = None;
                restore_member(&mut o_store, &o_hot, &o_owner, "farm", "carol", false, true)
                    .await
                    .unwrap();
                assert_eq!(
                    o_store.get_pen(&gid).unwrap().directory.as_ref().unwrap().retired_handles.get("carol"),
                    Some(&mid)
                );
                mid
            };
            let carol_mid_hex = hex::encode(carol_mid);

            // 2. Returning `carol` knocks!
            let c2_dir = TempStateDir::new("k-rc2");
            let c2_sub = knock_submit(c2_dir.path(), &client, &opened.door_key, "carol", "carol-new", true).await;

            // 2a. Wrong handle confirmation after SAS (`y`, then `"wrong"`) MUST fail closed (skip)!
            let (n_wrong, io_wrong) = fx.approve(false, &["y\n", "wrong\n"]).await.unwrap();
            assert_eq!(n_wrong, 0);
            let expected_warn = format!(
                "WARNING: This approval RESTORES @carol's original identity (member_id {carol_mid_hex}): they will inherit all app accounts keyed to @carol."
            );
            let warn_pos = io_wrong
                .prompts()
                .find(&expected_warn)
                .unwrap_or_else(|| panic!("expected restore warning in prompts:\n{}", io_wrong.prompts()));
            let sas_pos = io_wrong.prompts().find("[y/N]").expect("SAS prompt must appear");
            assert!(warn_pos < sas_pos, "restore warning MUST appear BEFORE SAS confirmation prompt");
            assert!(io_wrong.prompts().contains("Restore handle confirmation mismatch"));

            // 2b. EOF at handle confirmation prompt MUST fail closed with an error!
            let eof_err = fx
                .approve(false, &["y\n"])
                .await
                .expect_err("EOF at restore handle confirmation must fail closed");
            assert!(eof_err.to_string().contains("EOF"));

            // 2c. Valid confirmation (`y` + exact `"carol"`) succeeds!
            assert_eq!(fx.approve(false, &["y\n", "carol\n"]).await.unwrap().0, 1);
            {
                let o_store = fx.store();
                let rec = o_store.find_by_slug("farm").unwrap();
                let dir = rec.directory.as_ref().unwrap();
                assert_eq!(dir.members[&c2_sub.device_pubkey].member_id, Some(carol_mid));
                assert!(!dir.retired_handles.contains_key("carol"));
                assert!(!rec.pending_restored_member_ids.contains_key("carol"));
            }

            // 3. Kick `carol` again -> authorize restore -> `--cancel` (`cancel_restore_member`)!
            {
                let mut o_store = fx.store();
                let o_hot = fx.hot();
                let o_owner = fx.owner();
                kick_devices(&mut o_store, &o_hot, &o_owner, "farm", &[c2_sub.device_pubkey], true)
                    .await
                    .unwrap();
                fx.mock.lock().unwrap().directory_cbor = None;
                restore_member(&mut o_store, &o_hot, &o_owner, "farm", "carol", false, true)
                    .await
                    .unwrap();
                let cancelled = cancel_restore_member(&mut o_store, &o_owner, "farm", "carol")
                    .expect("cancel active restore must succeed");
                assert_eq!(cancelled.original_member_id, carol_mid_hex);
                let second_cancel = cancel_restore_member(&mut o_store, &o_owner, "farm", "carol")
                    .expect_err("second cancel with no pending restore must fail cleanly");
                assert!(second_cancel.to_string().contains("no pending restore"));
            }

            let c3_dir = TempStateDir::new("k-rc3");
            let _c3_sub =
                knock_submit(c3_dir.path(), &client, &opened.door_key, "carol", "carol-after-cancel", true).await;
            let cancelled_err = fx
                .approve(false, &["y\n", "carol\n"])
                .await
                .expect_err("knock after --cancel must be refused as retired handle");
            assert!(cancelled_err.to_string().contains("previously retired"));

            // 4. Expired pending restore -> pruned & fails closed!
            {
                let mut o_store = fx.store();
                let gid = fx.gid();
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
            let expired_err = fx
                .approve(false, &["y\n", "carol\n"])
                .await
                .expect_err("expired pending restore must fail closed");
            assert!(
                expired_err.to_string().contains("expired")
                    && expired_err.to_string().contains("previously retired")
            );
            assert!(!fx.store().find_by_slug("farm").unwrap().pending_restored_member_ids.contains_key("carol"));

            // 5. Active restore works even when `dir.handles_exhausted() == true`!
            {
                let mut o_store = fx.store();
                let o_hot = fx.hot();
                let o_owner = fx.owner();
                let mut dir = o_store.find_by_slug("farm").unwrap().directory.clone().unwrap();
                let mut idx = 0u16;
                while dir.retired_handles.len() < MAX_RETIRED_HANDLES {
                    idx += 1;
                    let mut mid = [0u8; 16];
                    mid[0..2].copy_from_slice(&idx.to_be_bytes());
                    mid[15] = 0x55;
                    dir.retired_handles.insert(format!("fill{idx:04}"), mid);
                }
                dir.handles_exhausted_at_unix = Some(1_780_000_000);
                publish_directory(&mut o_store, &o_hot, &o_owner, "farm", dir, false, true)
                    .await
                    .unwrap();
                restore_member(&mut o_store, &o_hot, &o_owner, "farm", "carol", false, true)
                    .await
                    .unwrap();
            }
            assert_eq!(fx.approve(false, &["y\n", "carol\n"]).await.unwrap().0, 1);
            let o_store_final = fx.store();
            let dir_final = o_store_final.find_by_slug("farm").unwrap().directory.as_ref().unwrap();
            assert_eq!(dir_final.retired_handles.len(), MAX_RETIRED_HANDLES - 1);
            assert_eq!(dir_final.handles_exhausted_at_unix, Some(1_780_000_000));
            assert!(!dir_final.retired_handles.contains_key("carol"));
        })
        .await;
    }
}
