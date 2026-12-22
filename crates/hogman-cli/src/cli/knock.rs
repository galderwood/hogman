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
use hogman_dag::pobox::{DoorKind, POBOX_ID_LEN};
use hogman_dag::{derive_pen_transport_key, normalize_and_validate_device_name};
use url::Url;

use crate::config::{load_config, resolve_effective_pen_arg};
use crate::ops::pobox_door::{
    DEFAULT_KNOCK_POLL_INTERVAL, DEFAULT_KNOCK_WAIT_DURATION, KNOCK_WAIT_TIMEOUT_MSG,
    KnockWaitOutcome, OpenedPoboxDoor, OwnerRequestAction, SubmittedKnock, VerifiedPoboxDrop,
    approve_pobox_join_drop, default_max_drops, fetch_and_verify_door_drops,
    forward_device_add_to_owner, list_pobox_owner_requests, open_pobox_door, parse_pobox_door_ttl,
    poll_knock_pickup, process_pobox_owner_request, submit_pobox_knock, sweep_expired_doors,
    verify_typed_sas,
};
use crate::ops::{load_or_init_master_seed, load_owner_secret_key_opt, resolve_pen};
use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, LocalFileKeychain, list_door_index};

use super::DEFAULT_REGISTRY_URL;
use super::terminal::sanitize_cli_display;

/// Abstract terminal I/O channel for interactive onboarding commands so prompts never hold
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

fn prompt_typed_sas<IO: ApprovePromptIo>(
    io: &mut IO,
    expected_sas: &str,
) -> anyhow::Result<String> {
    io.write_prompt(POBOX_SAS_PROMPT)?;
    let Some(line) = io.read_line()? else {
        bail!("canceled (EOF)");
    };
    let typed = line.trim().to_owned();
    if !verify_typed_sas(expected_sas, &typed) {
        bail!("verification code mismatch; canceled");
    }
    Ok(typed)
}

fn prompt_confirm_server<IO: ApprovePromptIo>(
    io: &mut IO,
    drop: &VerifiedPoboxDrop,
) -> anyhow::Result<String> {
    io.write_prompt(&format!(
        "Type SERVER to approve server access for '{}' ({}) on *.{} for 90 days [anything else cancels]: ",
        sanitize_cli_display(&drop.knock.handle),
        sanitize_cli_display(&drop.knock.device_name),
        sanitize_cli_display(&drop.pen_apex),
    ))?;
    let Some(line) = io.read_line()? else {
        bail!("approval canceled (must type SERVER to approve server access)");
    };
    let typed = line.trim().to_owned();
    if typed != "SERVER" {
        bail!("approval canceled (must type SERVER to approve server access)");
    }
    Ok(typed)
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

/// Runs `hogman knock <hgd1....> [--server]`, prints sanitized pen name and 6-digit SAS code,
/// and polls up to `max_wait` (default 2 min) for pickup.
#[allow(clippy::too_many_arguments)]
pub async fn run_pobox_knock<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    raw_door_key: &str,
    handle: Option<&str>,
    device_name: Option<&str>,
    is_server: bool,
    registry_override: Option<Url>,
    max_wait: Option<Duration>,
    poll_interval: Option<Duration>,
    io: &mut IO,
) -> anyhow::Result<SubmittedKnock> {
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let _ = sweep_expired_doors(&store, &keychain)?;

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
        None => Url::parse(DEFAULT_REGISTRY_URL)?,
    };
    let client = RegistryClient::for_state_dir(state_dir, registry_url, allow_insecure_http)?;

    let submitted = submit_pobox_knock(
        &mut store,
        &keychain,
        &client,
        raw_door_key,
        &effective_handle,
        &effective_device_name,
        is_server,
        allow_insecure_http,
    )
    .await?;

    if !json {
        io.write_output(&format!(
            "Knocked on pen '{}' ({}).\n  Verification code: {}\n",
            sanitize_cli_display(&submitted.pen_slug),
            sanitize_cli_display(&submitted.pen_apex),
            submitted.sas,
        ))?;
    }

    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &submitted.group_id);
    let outcome = poll_knock_pickup(
        &client,
        &sk_device,
        &submitted.group_id,
        &submitted.door_id,
        max_wait.unwrap_or(DEFAULT_KNOCK_WAIT_DURATION),
        poll_interval.unwrap_or(DEFAULT_KNOCK_POLL_INTERVAL),
    )
    .await?;

    if json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": submitted.group_id.to_hex(),
                "door_id": hex::encode(submitted.door_id),
                "pen_slug": submitted.pen_slug,
                "sas": submitted.sas,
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
                io.write_output(&format!("{KNOCK_WAIT_TIMEOUT_MSG}\n"))?;
            }
        }
    }

    Ok(submitted)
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
        for drop in &batch.drops {
            if drop.door_kind != DoorKind::JoinPen {
                continue;
            }
            io.write_prompt(&format_drop_summary(drop))?;
            let typed_sas = prompt_typed_sas(io, &drop.sas)?;
            let confirm_server = if drop.knock.wants_host {
                Some(prompt_confirm_server(io, drop)?)
            } else {
                None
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
                false,
                no_auto_renew,
            )
            .await?;
            approved_count += 1;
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
}
