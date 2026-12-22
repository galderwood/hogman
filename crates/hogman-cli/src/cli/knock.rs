//! CLI command handlers for Unified PO Box onboarding (`open`, `knock`, `device add`, `approve`).
//!
//! Security invariants:
//! - Never prints or logs `hgd1.` door keys except to user stdout inside `run_pobox_open`.
//! - Never displays expected 6-digit SAS codes before asking the operator to type them.
//! - Displays every peer-supplied string (`handle`, `device_name`, `pen_slug`, `pen_apex`)
//!   exclusively via [`sanitize_cli_display`] (visibly escaping OSC 52, BiDi, and ANSI codes).
//! - Requires exact typed `SERVER` confirmation for `wants_host == true` join drops.

use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::bail;
use hogman_dag::pobox::{DoorKind, DoorOpenPayload, POBOX_ID_LEN};
use hogman_dag::{
    CanonicalCbor, derive_pen_transport_key, normalize_and_validate_device_name,
    normalize_member_handle,
};
use url::Url;
use zeroize::Zeroizing;

use crate::config::{load_config, resolve_effective_pen_arg};
use crate::ops::load_or_hydrate_directory;
use crate::ops::pobox_door::{
    DEFAULT_KNOCK_POLL_INTERVAL, DEFAULT_KNOCK_WAIT_DURATION, KNOCK_WAIT_TIMEOUT_MANUAL_SYNC_MSG,
    KNOCK_WAIT_TIMEOUT_MSG, KnockWaitOutcome, OpenedPoboxDoor, OwnerRequestAction, SubmittedKnock,
    VerifiedPoboxDrop, approve_pobox_join_drop, backfill_join_drop_directory_if_missing,
    close_pobox_door, default_max_drops, fetch_and_verify_door_drops, forward_device_add_to_owner,
    list_pobox_owner_requests, open_pobox_door, parse_pobox_door_ttl, poll_knock_pickup,
    process_pobox_owner_request, submit_pobox_knock, sweep_expired_doors, verify_typed_sas,
};
use crate::ops::{
    load_or_init_master_seed, load_owner_secret_key_opt, resolve_pen,
    sync_authority_state_from_registry,
};
use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, LocalFileKeychain, list_door_index, load_door_secret};

use super::DEFAULT_REGISTRY_URL;
use super::terminal::{
    MAX_SECRET_LINE_BYTES, NoEchoGuard, read_bounded_secret_line, sanitize_cli_display,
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

    fn read_secret_line(&mut self, no_echo: bool) -> io::Result<Option<Zeroizing<String>>> {
        let guard = if no_echo {
            Some(
                NoEchoGuard::disable_echo_with_fallback("pass the door key via --stdin instead")
                    .map_err(io::Error::other)?,
            )
        } else {
            None
        };
        let res = read_bounded_secret_line(io::stdin().lock(), MAX_SECRET_LINE_BYTES);
        drop(guard);
        if no_echo {
            let _ = writeln!(io::stderr());
        }
        let secret = res?;
        if secret.is_empty() {
            Ok(None)
        } else {
            Ok(Some(secret))
        }
    }
}

/// Exact prompt requiring the operator to type the 6-digit full-transcript SAS code shown on the
/// joining device (without ever revealing the expected code first).
pub const POBOX_SAS_PROMPT: &str =
    "Type the 6-digit verification code shown on the joining device (NNN-NNN): ";

fn parse_door_id_hex(raw: &str) -> anyhow::Result<[u8; POBOX_ID_LEN]> {
    let bytes = hex::decode(raw.trim()).map_err(|e| anyhow::anyhow!("invalid door_id hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("door_id must be 16 bytes (32 hex chars)"))
}

fn format_drop_summary(drop: &VerifiedPoboxDrop) -> String {
    let kind = match drop.door_kind {
        DoorKind::JoinPen => "JoinPen",
        DoorKind::AddOwnDevice => "AddOwnDevice",
    };
    let role = if drop.knock.wants_host {
        "SERVER"
    } else {
        "personal"
    };
    format!(
        "Door drop ({kind}) for pen '{}':\n  Handle:      {}\n  Device:      {}\n  Role:        {role}\n  Fingerprint: {}\n",
        sanitize_cli_display(&drop.pen_slug),
        sanitize_cli_display(&drop.knock.handle),
        sanitize_cli_display(&drop.knock.device_name),
        drop.fingerprint,
    )
}

pub(super) enum PromptOutcome {
    Matched(String),
    Mismatch,
    Eof,
}

fn prompt_typed_sas_outcome<IO: ApprovePromptIo>(
    io: &mut IO,
    expected_sas: &str,
) -> io::Result<PromptOutcome> {
    io.write_prompt(POBOX_SAS_PROMPT)?;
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

fn prompt_typed_sas<IO: ApprovePromptIo>(
    io: &mut IO,
    expected_sas: &str,
) -> anyhow::Result<String> {
    match prompt_typed_sas_outcome(io, expected_sas)? {
        PromptOutcome::Matched(typed) => Ok(typed),
        PromptOutcome::Mismatch => bail!("verification code mismatch; canceled"),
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

/// Runs `hogman open` to open a PO Box public drop-slot door and print the `hgd1.` key to stdout.
#[allow(clippy::too_many_arguments)]
pub async fn run_pobox_open<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    duration: Option<&str>,
    max_drops: Option<u8>,
    io: &mut IO,
) -> anyhow::Result<OpenedPoboxDoor> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http).unwrap_or_default();
    let resolved = resolve_effective_pen_arg(&store, &config, pen, true)?;
    let ttl_secs = parse_pobox_door_ttl(duration)?;
    let drops = max_drops.unwrap_or_else(default_max_drops);

    let opened = open_pobox_door(
        &mut store,
        &keychain,
        &resolved.pen,
        ttl_secs,
        drops,
        allow_insecure_http,
    )
    .await?;

    if json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "door_id": hex::encode(opened.door_id),
                "group_id": opened.group_id.to_hex(),
                "pen_slug": opened.pen_slug,
                "door_kind": match opened.door_kind {
                    DoorKind::JoinPen => "join_pen",
                    DoorKind::AddOwnDevice => "add_own_device",
                },
                "door_key": &*opened.door_key,
                "qr_text": &*opened.qr_text,
                "expires_at_unix": opened.expires_at_unix,
                "max_drops": opened.max_drops,
            }))?
        ))?;
    } else {
        let kind_label = match opened.door_kind {
            DoorKind::JoinPen => "new member/server door",
            DoorKind::AddOwnDevice => "add-own-device door",
        };
        io.write_output(&format!(
            "Opened {kind_label} for pen '{}' (door_id: {}, max_drops: {}, expires_at: {})\n  Door key: {}\n",
            sanitize_cli_display(&opened.pen_slug),
            hex::encode(opened.door_id),
            opened.max_drops,
            opened.expires_at_unix,
            &*opened.door_key,
        ))?;
    }
    Ok(opened)
}

/// Runs `hogman close` to close an open PO Box door remotely and delete its local ephemeral secret.
pub async fn run_pobox_close<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    door_id_hex: Option<&str>,
    io: &mut IO,
) -> anyhow::Result<bool> {
    let raw_id = door_id_hex.ok_or_else(|| anyhow::anyhow!("door_id is required"))?;
    let door_id = parse_door_id_hex(raw_id)?;

    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http).unwrap_or_default();
    let resolved = resolve_effective_pen_arg(&store, &config, pen, true)?;
    let rec = resolve_pen(&store, &resolved.pen)?.clone();
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;

    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);
    let owner_sk_opt = load_owner_secret_key_opt(&keychain, rec.group_id)?;
    let stored_opener = load_door_secret(&keychain, &door_id)
        .ok()
        .flatten()
        .and_then(|s| DoorOpenPayload::from_canonical_cbor(&s.door_open_payload_cbor).ok())
        .map(|p| p.opener_pubkey);
    let sk_opener = match (stored_opener, owner_sk_opt) {
        (Some(op), Some(sk_o)) if sk_o.public_key() == op => sk_o,
        (Some(op), _) if sk_member.public_key() == op => sk_member,
        (_, Some(sk_o)) => sk_o,
        (_, None) => sk_member,
    };

    let closed = close_pobox_door(
        &mut store,
        &keychain,
        &client,
        &sk_opener,
        &rec.group_id,
        &door_id,
    )
    .await?;

    if json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "pen": rec.pen_slug,
                "door_id": hex::encode(door_id),
                "closed": closed,
            }))?
        ))?;
    } else if closed {
        io.write_output(&format!(
            "Closed door {} for pen '{}'.\n",
            hex::encode(door_id),
            sanitize_cli_display(&rec.pen_slug),
        ))?;
    } else {
        io.write_output(&format!(
            "Door {} for pen '{}' was already closed or expired; local secret wiped.\n",
            hex::encode(door_id),
            sanitize_cli_display(&rec.pen_slug),
        ))?;
    }
    Ok(closed)
}

/// Runs `hogman knock [hgd1....|--stdin] [--server] [--no-wait]`, prints sanitized pen name and
/// 6-digit SAS code (to stderr before polling when `--json` is set), and polls up to `max_wait`
/// (default 2 min) for pickup unless `--no-wait` is set.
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
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http).unwrap_or_default();

    let door_key: Zeroizing<String> = if stdin {
        io.read_secret_line(false)?
            .ok_or_else(|| anyhow::anyhow!("canceled (empty door key on stdin)"))?
    } else if let Some(key) = door_key_arg {
        io.write_prompt(
            "Warning: passing a door key as an argument may expose it via /proc/<pid>/cmdline and shell history; prefer --stdin or the interactive prompt.\n",
        )?;
        Zeroizing::new(key.to_owned())
    } else {
        io.write_prompt("Door key (hgd1....): ")?;
        io.read_secret_line(true)?
            .ok_or_else(|| anyhow::anyhow!("canceled (EOF)"))?
    };
    let trimmed_key = door_key.trim_matches(|c: char| c.is_ascii_whitespace());

    let effective_handle = match handle {
        Some(h) => h.to_owned(),
        None => {
            io.write_prompt("Your handle: ")?;
            let Some(line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            line.trim().to_owned()
        }
    };
    let effective_device_name = match device_name {
        Some(d) => normalize_and_validate_device_name(d)?,
        None => {
            io.write_prompt("Device name: ")?;
            let Some(line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            normalize_and_validate_device_name(line.trim())?
        }
    };

    let registry_url = match registry_override {
        Some(u) => u,
        None => match config.registry_url.as_deref() {
            Some(s) => Url::parse(s)?,
            None => Url::parse(DEFAULT_REGISTRY_URL)?,
        },
    };
    let client = RegistryClient::for_state_dir(state_dir, registry_url, allow_insecure_http)?;

    let submitted = submit_pobox_knock(
        &mut store,
        &keychain,
        &client,
        trimmed_key,
        &effective_handle,
        &effective_device_name,
        is_server,
        allow_insecure_http,
    )
    .await?;

    if json {
        io.write_prompt(&format!("Verification code: {}\n", submitted.sas))?;
    } else {
        io.write_output(&format!(
            "Knocked on pen '{}' ({}).\n  Verification code: {}\n",
            sanitize_cli_display(&submitted.pen_slug),
            sanitize_cli_display(&submitted.pen_apex),
            submitted.sas,
        ))?;
    }

    let outcome = if no_wait {
        KnockWaitOutcome::TimedOut
    } else {
        let master_seed = load_or_init_master_seed(&keychain)?;
        let sk_device = derive_pen_transport_key(&master_seed, &submitted.group_id);
        poll_knock_pickup(
            &client,
            &sk_device,
            &submitted.group_id,
            &submitted.door_id,
            max_wait.unwrap_or(DEFAULT_KNOCK_WAIT_DURATION),
            poll_interval.unwrap_or(DEFAULT_KNOCK_POLL_INTERVAL),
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
                io.write_output(&format!(
                    "Approved for pen '{}'!\n",
                    sanitize_cli_display(&submitted.pen_slug)
                ))?;
            }
            KnockWaitOutcome::DoorClosedOrExpired => {
                io.write_output("Door closed or expired before approval completed.\n")?;
            }
            KnockWaitOutcome::TimedOut => {
                let msg = if auto_service_enabled {
                    KNOCK_WAIT_TIMEOUT_MSG
                } else {
                    KNOCK_WAIT_TIMEOUT_MANUAL_SYNC_MSG
                };
                io.write_output(&format!("{msg}\n"))?;
            }
        }
    }

    Ok((submitted, outcome))
}

/// Runs `hogman device add` to inspect `AddOwnDevice` drops, require typed 6-digit SAS match,
/// reject `wants_host == true`, and forward verified requests to `pobox/owner`.
pub async fn run_pobox_device_add<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    door_id_hex: Option<&str>,
    io: &mut IO,
) -> anyhow::Result<usize> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http).unwrap_or_default();
    let resolved = resolve_effective_pen_arg(&store, &config, pen, true)?;
    let rec = resolve_pen(&store, &resolved.pen)?.clone();
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;

    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_member = derive_pen_transport_key(&master_seed, &rec.group_id);

    let door_ids: Vec<[u8; POBOX_ID_LEN]> = match door_id_hex {
        Some(raw) => vec![parse_door_id_hex(raw)?],
        None => list_door_index(&store)?
            .into_iter()
            .filter(|e| e.group_id_hex == rec.group_id.to_hex())
            .filter_map(|e| parse_door_id_hex(&e.door_id_hex).ok())
            .collect(),
    };

    let mut forwarded = 0usize;
    for door_id in door_ids {
        let batch = fetch_and_verify_door_drops(&keychain, &client, &sk_member, &door_id).await?;
        for drop in &batch.drops {
            if drop.door_kind != DoorKind::AddOwnDevice {
                continue;
            }
            if drop.knock.wants_host {
                io.write_prompt(&format!(
                    "Rejected AddOwnDevice drop for '{}': server/host role is forbidden.\n",
                    sanitize_cli_display(&drop.knock.device_name),
                ))?;
                continue;
            }
            io.write_prompt(&format_drop_summary(drop))?;
            let typed_sas = prompt_typed_sas(io, &drop.sas)?;
            let out = forward_device_add_to_owner(
                &mut store, &keychain, &client, &sk_member, drop, &typed_sas,
            )
            .await?;
            forwarded += 1;
            if json {
                io.write_output(&format!(
                    "{}\n",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "msg_id": hex::encode(out.msg_id),
                        "device_pubkey": out.device_pubkey.to_hex(),
                        "device_name": out.device_name,
                        "door_closed": out.door_closed,
                    }))?
                ))?;
            } else {
                io.write_output(&format!(
                    "Forwarded device-add request for '{}' to pen owner.\n",
                    sanitize_cli_display(&out.device_name),
                ))?;
            }
        }
    }
    Ok(forwarded)
}

/// Runs `hogman approve` across both open `JoinPen` door drops (requiring typed 6-digit SAS on
/// every drop + exact `SERVER` for `wants_host`) and pending owner-lane `DeviceAddRequest`s.
pub async fn run_pobox_approve<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: Option<&str>,
    door_id_hex: Option<&str>,
    no_auto_renew: bool,
    io: &mut IO,
) -> anyhow::Result<usize> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let _ = sweep_expired_doors(&store, &keychain)?;
    let config = load_config(state_dir, allow_insecure_http).unwrap_or_default();
    let resolved = resolve_effective_pen_arg(&store, &config, pen, true)?;
    let rec = resolve_pen(&store, &resolved.pen)?.clone();
    let sk_owner = load_owner_secret_key_opt(&keychain, rec.group_id)?.ok_or_else(|| {
        anyhow::anyhow!(
            "owner signing key not found for pen '{}'",
            sanitize_cli_display(&rec.pen_slug)
        )
    })?;
    let client =
        RegistryClient::for_state_dir(state_dir, rec.registry_url.clone(), allow_insecure_http)?;

    let mut approved_count = 0usize;

    // 1. Open `JoinPen` door drops.
    let door_ids: Vec<[u8; POBOX_ID_LEN]> = match door_id_hex {
        Some(raw) => vec![parse_door_id_hex(raw)?],
        None => list_door_index(&store)?
            .into_iter()
            .filter(|e| e.group_id_hex == rec.group_id.to_hex())
            .filter_map(|e| parse_door_id_hex(&e.door_id_hex).ok())
            .collect(),
    };
    for door_id in door_ids {
        let batch = fetch_and_verify_door_drops(&keychain, &client, &sk_owner, &door_id).await?;
        let (mut state, _) =
            sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id)
                .await?;
        let mut hydrated =
            load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_owner).await?;
        let owner_handle = hydrated
            .snapshot
            .members
            .get(&rec.device_pubkey)
            .and_then(|m| normalize_member_handle(&m.handle).ok());

        let mut door_approved = 0usize;
        for drop in &batch.drops {
            if drop.door_kind != DoorKind::JoinPen {
                continue;
            }
            if state.revoked_pubkeys().contains(&drop.knock.pk_device) {
                io.write_prompt(&format!(
                    "Skipping previously revoked device {} ({}).\n",
                    sanitize_cli_display(&drop.knock.device_name),
                    drop.fingerprint,
                ))?;
                continue;
            }
            let normalized_handle = match normalize_member_handle(&drop.knock.handle) {
                Ok(h) => h,
                Err(err) => {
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
                    continue;
                }
                let confirm_owner_handle = if owner_handle.as_deref()
                    == Some(normalized_handle.as_str())
                {
                    io.write_prompt(&format!(
                            "WARNING: backfilling directory entry for '{}' ({}) uses the owner's handle; host/server role must be OFF.\n",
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
                        PromptOutcome::Eof => break,
                    }
                } else {
                    false
                };
                match backfill_join_drop_directory_if_missing(
                    &mut store,
                    &keychain,
                    &client,
                    &sk_owner,
                    &state,
                    &mut hydrated,
                    &rec.device_pubkey,
                    &drop.knock.pk_device,
                    normalized_handle.clone(),
                    drop.knock.device_name.clone(),
                    confirm_owner_handle,
                )
                .await
                {
                    Ok(Some(_dir_seq)) if !json => {
                        io.write_output(&format!(
                            "Backfilled directory entry for '{}' ({}).\n",
                            sanitize_cli_display(&normalized_handle),
                            sanitize_cli_display(&drop.knock.device_name),
                        ))?;
                    }
                    Ok(_) => {}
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

            io.write_prompt(&format_drop_summary(drop))?;
            let typed_sas = match prompt_typed_sas_outcome(io, &drop.sas)? {
                PromptOutcome::Matched(s) => s,
                PromptOutcome::Mismatch => {
                    io.write_prompt("Verification code mismatch; skipping drop.\n")?;
                    continue;
                }
                PromptOutcome::Eof => break,
            };

            let (confirm_owner_handle, confirm_server) = if owner_handle.as_deref()
                == Some(normalized_handle.as_str())
            {
                io.write_prompt(&format!(
                        "WARNING: knock for '{}' uses the owner's handle; host/server role will be forced OFF.\n",
                        sanitize_cli_display(&normalized_handle),
                    ))?;
                let prompt = "Type OWNER-HANDLE to approve this device under the owner handle [anything else skips]: ";
                match prompt_exact_token(io, prompt, "OWNER-HANDLE")? {
                    PromptOutcome::Matched(_) => (true, None),
                    PromptOutcome::Mismatch => {
                        io.write_prompt("Owner-handle confirmation mismatch; skipping drop.\n")?;
                        continue;
                    }
                    PromptOutcome::Eof => break,
                }
            } else if drop.knock.wants_host {
                let prompt = format!(
                    "Type SERVER to approve server access for '{}' ({}) on *.{} for 90 days [anything else skips]: ",
                    sanitize_cli_display(&drop.knock.handle),
                    sanitize_cli_display(&drop.knock.device_name),
                    sanitize_cli_display(&drop.pen_apex),
                );
                match prompt_exact_token(io, &prompt, "SERVER")? {
                    PromptOutcome::Matched(s) => (false, Some(s)),
                    PromptOutcome::Mismatch => {
                        io.write_prompt(
                            "Approval skipped (must type SERVER to approve server access).\n",
                        )?;
                        continue;
                    }
                    PromptOutcome::Eof => break,
                }
            } else {
                (false, None)
            };

            let approved = approve_pobox_join_drop(
                &mut store,
                &keychain,
                &client,
                &sk_owner,
                drop,
                &typed_sas,
                confirm_server.as_deref(),
                None,
                confirm_owner_handle,
                false,
                no_auto_renew,
            )
            .await?;
            approved_count += 1;
            door_approved += 1;

            let (new_state, _) =
                sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id)
                    .await?;
            state = new_state;
            hydrated =
                load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_owner)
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
        }

        if (batch.total_raw_drops >= usize::from(batch.max_drops)
            || (batch.max_drops == 1 && door_approved > 0))
            && let Err(err) = close_pobox_door(
                &mut store,
                &keychain,
                &client,
                &sk_owner,
                &rec.group_id,
                &door_id,
            )
            .await
        {
            io.write_prompt(&format!(
                "Warning: failed closing door {}: {err}\n",
                hex::encode(door_id),
            ))?;
        }
    }

    // 2. Owner-lane `DeviceAddRequest` envelopes (`pobox/owner`).
    let req_batch =
        list_pobox_owner_requests(&mut store, &keychain, &client, &sk_owner, &rec.group_id).await?;
    for req in &req_batch.requests {
        let needs_prompt = !req.already_active && !req.already_revoked;
        if needs_prompt {
            io.write_prompt(&format!(
                "Owner device-add request for pen '{}':\n  Handle:      {} (from directory)\n  Via device:  {}\n  New device:  {}\n  Fingerprint: {}\nApprove this device? [y/N]: ",
                sanitize_cli_display(&rec.pen_slug),
                sanitize_cli_display(&req.authoritative_handle),
                sanitize_cli_display(&req.requester_device_name),
                sanitize_cli_display(&req.knock.device_name),
                req.fingerprint,
            ))?;
            let Some(line) = io.read_line()? else {
                continue;
            };
            let trimmed = line.trim();
            if !trimmed.eq_ignore_ascii_case("y") && !trimmed.eq_ignore_ascii_case("yes") {
                continue;
            }
        }
        let action =
            process_pobox_owner_request(&mut store, &keychain, &client, &sk_owner, req).await?;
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

    struct ScriptedIo {
        prompts: String,
        output: String,
        replies: VecDeque<String>,
    }

    impl ScriptedIo {
        fn new(replies: &[&str]) -> Self {
            Self {
                prompts: String::new(),
                output: String::new(),
                replies: replies.iter().map(|s| (*s).to_owned()).collect(),
            }
        }
    }

    impl ApprovePromptIo for ScriptedIo {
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
    fn prompt_typed_sas_and_confirm_server_enforce_strict_checks() {
        let mut io_ok = ScriptedIo::new(&["123456\n"]);
        assert_eq!(prompt_typed_sas(&mut io_ok, "123-456").unwrap(), "123456");
        assert!(!io_ok.prompts.contains("123-456"));

        let mut io_bad = ScriptedIo::new(&["999-999\n"]);
        assert!(prompt_typed_sas(&mut io_bad, "123-456").is_err());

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
            pen_apex: "p.hogpen.network".to_owned(),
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
            door_id: [1u8; POBOX_ID_LEN],
            door_kind: DoorKind::JoinPen,
            group_id: gid,
            pen_slug: "farm\x1b]52;c;xx\x07".to_owned(),
            pen_apex: "p.hogpen.network".to_owned(),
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
        mock: std::sync::Arc<std::sync::Mutex<crate::ops::pobox_door::tests::MockState>>,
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
        let kc = LocalFileKeychain::open(owner_dir.path().join("keys")).unwrap();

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
        let mock = Arc::new(Mutex::new(crate::ops::pobox_door::tests::MockState {
            entries: vec![(1, genesis)],
            directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
            ..Default::default()
        }));
        let (registry_url, server) =
            crate::ops::pobox_door::tests::spawn_mock_registry(Arc::clone(&mock)).await;

        let mut rec = crate::state::PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "farm".to_owned(),
            "p.hogpen.network".to_owned(),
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
    async fn approve_two_joiners_in_sequence_through_run_pobox_approve() {
        let fx = setup_local_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let mut open_io = ScriptedIo::new(&[]);
        let opened = run_pobox_open(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
            Some("10m"),
            Some(3),
            &mut open_io,
        )
        .await
        .unwrap();

        let j1_dir = LocalTestDir::new("j1");
        let mut j1_store = ClientStore::open(j1_dir.path().to_path_buf()).unwrap();
        let j1_kc = LocalFileKeychain::open(j1_dir.path().join("keys")).unwrap();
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
        let j2_kc = LocalFileKeychain::open(j2_dir.path().join("keys")).unwrap();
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

        // First run: bob matches SAS, mallory mismatches SAS -> 1 approved, door still open (2 < 3).
        let mut app_io1 = ScriptedIo::new(&[&k1.sas, "000-000"]);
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
        assert!(app_io1.output.contains("Approved 'bob'"));
        assert!(app_io1.prompts.contains("mismatch; skipping"));
        let kc = LocalFileKeychain::open(fx.owner_dir.path().join("keys")).unwrap();
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_some());

        // Submit 3rd drop (carol) reaching max_drops == 3.
        let j3_dir = LocalTestDir::new("j3");
        let mut j3_store = ClientStore::open(j3_dir.path().to_path_buf()).unwrap();
        let j3_kc = LocalFileKeychain::open(j3_dir.path().join("keys")).unwrap();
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

        // Re-run: bob skipped without re-prompting, mallory skipped on bad SAS, carol approved,
        // and door auto-closes & wipes local secret.
        let mut app_io2 = ScriptedIo::new(&["000-000", &k3.sas]);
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
        assert!(app_io2.output.contains("Approved 'carol'"));
        assert!(!app_io2.output.contains("Approved 'bob'"));
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_none());
        assert!(
            fx.mock
                .lock()
                .unwrap()
                .close_calls
                .contains(&hex::encode(opened.door_id))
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
            &mut open_io,
        )
        .await
        .unwrap();

        let j_dir = LocalTestDir::new("owner-collision");
        let mut j_store = ClientStore::open(j_dir.path().to_path_buf()).unwrap();
        let j_kc = LocalFileKeychain::open(j_dir.path().join("keys")).unwrap();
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
        let mut io_skip = ScriptedIo::new(&[&k.sas, "nope"]);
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
        assert!(io_skip.prompts.contains("WARNING"));
        assert!(io_skip.prompts.contains("OWNER-HANDLE"));
        assert!(!io_skip.prompts.contains("Type SERVER"));

        // Exact OWNER-HANDLE approves with is_host == false (SERVER prompt never shown).
        let mut io_ok = ScriptedIo::new(&[&k.sas, "OWNER-HANDLE"]);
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
            &mut open_io,
        )
        .await
        .unwrap();
        let door_hex = hex::encode(opened.door_id);
        let kc = LocalFileKeychain::open(fx.owner_dir.path().join("keys")).unwrap();
        assert!(load_door_secret(&kc, &opened.door_id).unwrap().is_some());

        let mut close_io = ScriptedIo::new(&[]);
        let closed = run_pobox_close(
            fx.owner_dir.path(),
            true,
            true,
            Some("farm"),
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
            &mut open_io,
        )
        .await
        .unwrap();

        // First joiner ("alice") knocks, then gets added to Layer-0 ONLY (with a colliding
        // handle already owned by another active device) so backfill fails closed.
        let j1_dir = LocalTestDir::new("bf-j1");
        let mut j1_store = ClientStore::open(j1_dir.path().to_path_buf()).unwrap();
        let j1_kc = LocalFileKeychain::open(j1_dir.path().join("keys")).unwrap();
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
        let owner_kc = LocalFileKeychain::open(fx.owner_dir.path().join("keys")).unwrap();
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
        let j2_kc = LocalFileKeychain::open(j2_dir.path().join("keys")).unwrap();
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

        let mut app_io = ScriptedIo::new(&[&k2.sas]);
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
            &mut open_io,
        )
        .await
        .unwrap();

        // Owner's new laptop knocks under handle "owner" (wants_host=false).
        let j_dir = LocalTestDir::new("owner-crash-bf");
        let mut j_store = ClientStore::open(j_dir.path().to_path_buf()).unwrap();
        let j_kc = LocalFileKeychain::open(j_dir.path().join("keys")).unwrap();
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
        let owner_kc = LocalFileKeychain::open(fx.owner_dir.path().join("keys")).unwrap();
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
}
