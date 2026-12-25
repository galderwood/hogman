//! CLI command handlers for `hogman msg`, `hogman shout`, and `hogman inbox`.
//!
//! Security rules (Draft v5):
//! - **Display rule (`S2`):** EVERY peer-controlled string (`body_text`, sender handle,
//!   `pen_slug`, rejection reason) is rendered exclusively through [`sanitize_cli_display`],
//!   visibly escaping OSC 52, ANSI escapes, BiDi overrides, and control characters without
//!   deleting or silently truncating.
//! - `SecretDrop` and `AgentResult` are shown strictly as metadata; plaintext secrets and raw
//!   agent bytes are NEVER written to a TTY or logs.

use std::path::PathBuf;

use anyhow::bail;
use hogman_dag::pobox::MailBody;
use hogman_dag::{DirectorySnapshot, Ed25519PublicKey, derive_pen_transport_key};

use crate::config::resolve_effective_pen_arg;
use crate::ops::pobox::{
    SendDirectOutcome, SendShoutOutcome, consume_secret_drop_to_file, load_or_hydrate_directory,
    parse_msg_id_hex, read_secret_drop_file, send_direct_message, send_shout, sync_direct_inbox,
    sync_shouts, sync_shouts_with_options,
};
use crate::ops::pobox_door::sweep_expired_doors;
use crate::ops::{
    load_device_hybrid_kem, load_master_seed_readonly, load_or_unwrap_verified_pen_gmk,
    load_owner_secret_key, load_verified_pen_gmk, resolve_pen, sync_authority_state_from_registry,
    unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    AgentResultMeta, ClientStore, InboxEntry, InboxKind, LocalFileKeychain, SealedSecretIndexEntry,
    list_agent_results, list_inbox_entries, list_sealed_secrets, reset_clock_watermark,
    sweep_expired_sealed_secrets,
};

use super::knock::{PromptOutcome, StdApproveIo, prompt_exact_token};
use super::style;
use super::terminal::sanitize_cli_display;
use super::{CliContext, note_implicit_pen};

fn resolve_sender_label(sender_pk_hex: &str, dir: Option<&DirectorySnapshot>) -> String {
    if let Some(d) = dir
        && let Ok(pk) = Ed25519PublicKey::from_hex(sender_pk_hex)
        && let Some(profile) = d.members.get(&pk)
    {
        return format!("@{}", sanitize_cli_display(&profile.handle));
    }
    let short: String = sender_pk_hex.chars().take(12).collect();
    sanitize_cli_display(&short)
}

/// Formats a [`SendDirectOutcome`] for terminal output with all peer strings sanitized.
pub fn format_send_direct_summary(recipient_handle: &str, outcome: &SendDirectOutcome) -> String {
    let safe_recipient = sanitize_cli_display(recipient_handle);
    let mut lines = vec![format!(
        "Sent to {safe_recipient}: {}/{} device(s) accepted",
        outcome.accepted_msg_ids.len(),
        outcome.target_devices.len()
    )];
    for rej in &outcome.rejected {
        lines.push(format!(
            "  rejected [{}]: {}",
            style::short_hex_fingerprint(&rej.recipient_device_pubkey.to_hex()),
            sanitize_cli_display(&rej.reason)
        ));
    }
    lines.join("\n")
}

/// Formats a [`SendShoutOutcome`] for terminal output with `pen_slug` sanitized.
pub fn format_send_shout_summary(pen_slug: &str, outcome: &SendShoutOutcome) -> String {
    let label = if outcome.pinned {
        "pinned shout"
    } else {
        "shout"
    };
    format!(
        "Posted {label} #{} to '{}' (epoch {}).",
        outcome.seq,
        sanitize_cli_display(pen_slug),
        outcome.gmk_epoch,
    )
}

/// Renders inbox text messages, sealed-secret metadata, and agent-result metadata with every
/// peer-controlled string passed exclusively through [`sanitize_cli_display`].
///
/// Never renders `SecretDrop` plaintext or raw `AgentResult` bytes.
pub fn format_inbox_display(
    pen_slug: &str,
    entries: &[InboxEntry],
    secrets: &[SealedSecretIndexEntry],
    agent_results: &[AgentResultMeta],
    dir: Option<&DirectorySnapshot>,
) -> String {
    let safe_pen = sanitize_cli_display(pen_slug);
    if entries.is_empty() && secrets.is_empty() && agent_results.is_empty() {
        return format!("Inbox — {safe_pen} (empty)");
    }

    let mut sections: Vec<String> = Vec::new();
    let mut main_section = format!("Inbox — {safe_pen}");
    for entry in entries {
        let sender = resolve_sender_label(&entry.sender_pubkey_hex, dir);
        let tag = match entry.kind {
            InboxKind::DirectText => "[dm]".to_owned(),
            InboxKind::Shout => match entry.shout_seq {
                Some(seq) => format!("[shout #{seq}]"),
                None => "[shout]".to_owned(),
            },
            InboxKind::PinnedShout => match entry.shout_seq {
                Some(seq) => format!("[pinned #{seq}]"),
                None => "[pinned]".to_owned(),
            },
        };
        let safe_body = sanitize_cli_display(&entry.body_text);
        let when = style::format_unix_brief(entry.sent_at_unix);
        main_section.push_str(&format!("\n  {tag} {sender} ({when}): {safe_body}"));
    }
    sections.push(main_section);

    if !secrets.is_empty() {
        let mut block = String::from("Sealed secrets:");
        for sec in secrets {
            let safe_id = sanitize_cli_display(&sec.msg_id_hex);
            let exp = style::format_unix_brief(sec.expires_at_unix);
            block.push_str(&format!(
                "\n  [sealed secret {safe_id} — expires {exp}]\n    hogman inbox read-secret {safe_id} --out <path>"
            ));
        }
        sections.push(block);
    }

    if !agent_results.is_empty() {
        let mut block = String::from("Agent results:");
        for ar in agent_results {
            let safe_id = sanitize_cli_display(&ar.msg_id_hex);
            let sender = resolve_sender_label(&ar.sender_pubkey_hex, dir);
            block.push_str(&format!(
                "\n  [agent result {safe_id} — {} bytes from {sender}]",
                ar.byte_len
            ));
        }
        sections.push(block);
    }

    sections.join("\n\n")
}

/// CLI entrypoint for `hogman msg [--pen <pen>] <@handle> (<text> | --secret-file <path>)`.
pub(super) async fn run_msg(
    ctx: &CliContext,
    pen: Option<String>,
    recipient: String,
    text: Option<String>,
    secret_file: Option<PathBuf>,
) -> anyhow::Result<()> {
    let body = match (text, secret_file) {
        (Some(msg), None) => MailBody::TextMessage(msg),
        (None, Some(path)) => {
            let mut secret = read_secret_drop_file(&path)?;
            MailBody::SecretDrop(std::mem::take(&mut *secret))
        }
        (Some(_), Some(_)) => {
            bail!("specify either message text or --secret-file, not both")
        }
        (None, None) => {
            bail!("message text or --secret-file is required")
        }
    };

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let now_unix = unix_now_secs();
    if let Err(err) = sweep_expired_doors(&store, &keychain) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors before send");
    }
    if let Err(err) = sweep_expired_sealed_secrets(&store, &rec.group_id, now_unix) {
        tracing::warn!(
            pen = %rec.pen_slug,
            %err,
            "failed sweeping expired sealed secrets before send"
        );
    }
    let master_seed = load_master_seed_readonly(&keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;
    let (state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id).await?;
    let _gmk =
        load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state).await?;
    let dir =
        load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_device).await?;

    let outcome = send_direct_message(
        &client, &sk_device, &state, &dir, &recipient, body, now_unix,
    )
    .await?;

    if ctx.json {
        let json = serde_json::json!({
            "pen": rec.pen_slug,
            "recipient": recipient,
            "target_devices": outcome.target_devices.len(),
            "accepted": outcome.accepted_msg_ids.iter().map(hex::encode).collect::<Vec<_>>(),
            "rejected": outcome.rejected.iter().map(|r| serde_json::json!({
                "recipient_device_pubkey": r.recipient_device_pubkey.to_hex(),
                "msg_id": hex::encode(r.msg_id),
                "reason": r.reason,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        println!("{}", format_send_direct_summary(&recipient, &outcome));
    }
    Ok(())
}

/// CLI entrypoint for `hogman shout [--pen <pen>] [--pin] <text>`.
pub(super) async fn run_shout(
    ctx: &CliContext,
    pen: Option<String>,
    pinned: bool,
    text: String,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let now_unix = unix_now_secs();
    if let Err(err) = sweep_expired_doors(&store, &keychain) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors before shout");
    }
    if let Err(err) = sweep_expired_sealed_secrets(&store, &rec.group_id, now_unix) {
        tracing::warn!(
            pen = %rec.pen_slug,
            %err,
            "failed sweeping expired sealed secrets before shout"
        );
    }
    let sk_sender = if pinned {
        load_owner_secret_key(&keychain, rec.group_id)?
    } else {
        let master_seed = load_master_seed_readonly(&keychain)?;
        derive_pen_transport_key(&master_seed, &rec.group_id)
    };
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;
    let (state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_sender, &rec.group_id).await?;
    let gmk = match load_verified_pen_gmk(&keychain, &state) {
        Ok(gmk) => gmk,
        Err(_) => {
            let master_seed = load_master_seed_readonly(&keychain)?;
            let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
            load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state)
                .await?
        }
    };

    let outcome = send_shout(&client, &sk_sender, &state, &gmk, &text, pinned, now_unix).await?;

    if ctx.json {
        let json = serde_json::json!({
            "pen": rec.pen_slug,
            "msg_id": hex::encode(outcome.msg_id),
            "gmk_epoch": outcome.gmk_epoch,
            "pinned": outcome.pinned,
            "seq": outcome.seq,
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        println!("{}", format_send_shout_summary(&rec.pen_slug, &outcome));
    }
    Ok(())
}

/// CLI entrypoint for `hogman inbox [--pen <pen>]` (and hidden `--reset-clock-guard`).
pub(super) async fn run_inbox(
    ctx: &CliContext,
    pen: Option<String>,
    reset_clock_guard: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let now_unix = unix_now_secs();
    if reset_clock_guard {
        let mut io = StdApproveIo;
        let prompt = format!(
            "Type RESET-CLOCK to lower the PO Box clock watermark for pen '{}' to current time (all replay entries and floors are kept): ",
            sanitize_cli_display(&rec.pen_slug),
        );
        match prompt_exact_token(&mut io, &prompt, "RESET-CLOCK")? {
            PromptOutcome::Matched(_) => {}
            PromptOutcome::Mismatch => bail!("confirmation mismatch; clock watermark unchanged"),
            PromptOutcome::Eof => bail!("canceled (EOF); clock watermark unchanged"),
        }
        let (previous, new) = reset_clock_watermark(&store, &rec.group_id, now_unix)?;
        if ctx.json {
            let json = serde_json::json!({
                "pen": rec.pen_slug,
                "previous_max_now_seen_unix": previous,
                "new_max_now_seen_unix": new,
                "entries_preserved": true,
            });
            println!("{}", serde_json::to_string_pretty(&json)?);
        } else {
            println!(
                "Lowered PO Box clock watermark for pen '{}' from {} to {} (all replay entries and floors preserved).",
                sanitize_cli_display(&rec.pen_slug),
                style::format_unix_brief(previous),
                style::format_unix_brief(new),
            );
        }
        return Ok(());
    }
    if let Err(err) = sweep_expired_doors(&store, &keychain) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors before inbox sync");
    }
    if let Err(err) = sweep_expired_sealed_secrets(&store, &rec.group_id, now_unix) {
        tracing::warn!(
            pen = %rec.pen_slug,
            %err,
            "failed sweeping expired sealed secrets before inbox sync"
        );
    }

    let master_seed = load_master_seed_readonly(&keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;
    let (mut state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id).await?;

    let mut sync_warnings: Vec<String> = Vec::new();
    match load_device_hybrid_kem(&keychain, rec.group_id) {
        Ok(device_kp) => {
            if let Err(err) =
                sync_direct_inbox(&client, &store, &state, &sk_device, &device_kp, now_unix).await
            {
                tracing::warn!(pen = %rec.pen_slug, %err, "direct inbox sync failed; showing local state");
                sync_warnings.push(format!(
                    "direct inbox sync failed (showing cached local state): {}",
                    sanitize_cli_display(&err.to_string())
                ));
            }
        }
        Err(err) => {
            tracing::warn!(pen = %rec.pen_slug, %err, "device hybrid KEM key unavailable; skipping direct inbox sync");
            sync_warnings.push(format!(
                "device encryption key unavailable; direct inbox sync skipped ({})",
                sanitize_cli_display(&err.to_string())
            ));
        }
    }
    match load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state).await
    {
        Ok(gmk) => match sync_shouts(&client, &store, &state, &gmk, &sk_device, now_unix).await {
            Ok(out) if out.needs_layer0_resync => {
                let (resynced_state, _meta) = sync_authority_state_from_registry(
                    &mut store,
                    &client,
                    &sk_device,
                    &rec.group_id,
                )
                .await?;
                state = resynced_state;
                match load_or_unwrap_verified_pen_gmk(
                    &mut store, &keychain, &client, &sk_device, &state,
                )
                .await
                {
                    Ok(new_gmk) => {
                        if let Err(err) = sync_shouts_with_options(
                            &client,
                            &store,
                            &state,
                            &new_gmk,
                            &sk_device,
                            now_unix,
                            &out.future_epoch_seqs,
                        )
                        .await
                        {
                            tracing::warn!(pen = %rec.pen_slug, %err, "shout retry sync failed after Layer-0 resync");
                            sync_warnings.push(format!(
                                "shout sync failed after Layer-0 resync (showing cached local state): {}",
                                sanitize_cli_display(&err.to_string())
                            ));
                        }
                    }
                    Err(err) => {
                        tracing::warn!(pen = %rec.pen_slug, %err, "failed reloading/unwrapping verified GMK after Layer-0 resync");
                        sync_warnings.push(format!(
                            "failed unwrapping pen GMK after Layer-0 resync; shout sync skipped ({})",
                            sanitize_cli_display(&err.to_string())
                        ));
                    }
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(pen = %rec.pen_slug, %err, "shout sync failed; showing local state");
                sync_warnings.push(format!(
                    "shout sync failed (showing cached local state): {}",
                    sanitize_cli_display(&err.to_string())
                ));
            }
        },
        Err(err) => {
            tracing::warn!(pen = %rec.pen_slug, %err, "failed loading/unwrapping verified GMK; skipping shout sync");
            sync_warnings.push(format!(
                "failed unwrapping pen GMK; shout sync skipped ({})",
                sanitize_cli_display(&err.to_string())
            ));
        }
    }

    let entries = list_inbox_entries(&store, &rec.group_id)?;
    let secrets = list_sealed_secrets(&store, &rec.group_id)?;
    let agent_results = list_agent_results(&store, &rec.group_id)?;
    let display_dir = match load_or_hydrate_directory(
        &store,
        &keychain,
        &state,
        Some(&client),
        &sk_device,
    )
    .await
    {
        Ok(dir) => Some(dir),
        Err(err) => {
            tracing::warn!(pen = %rec.pen_slug, %err, "directory refresh failed; using cached local directory");
            sync_warnings.push(format!(
                "member directory refresh failed (sender names may be stale): {}",
                sanitize_cli_display(&err.to_string())
            ));
            store
                .get_pen(&rec.group_id)
                .and_then(|r| r.directory.clone())
        }
    };

    if ctx.json {
        let mut json = serde_json::json!({
            "pen": rec.pen_slug,
            "messages": entries,
            "sealed_secrets": secrets,
            "agent_results": agent_results,
        });
        if !sync_warnings.is_empty()
            && let Some(obj) = json.as_object_mut()
        {
            obj.insert("warnings".to_owned(), serde_json::json!(sync_warnings));
        }
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        for warning in &sync_warnings {
            eprintln!("Warning: {warning}");
        }
        println!(
            "{}",
            format_inbox_display(
                &rec.pen_slug,
                &entries,
                &secrets,
                &agent_results,
                display_dir.as_ref(),
            )
        );
    }
    Ok(())
}

/// CLI entrypoint for `hogman inbox read-secret [--pen <pen>] [--force] <msg_id> --out <path>`.
pub(super) async fn run_inbox_read_secret(
    ctx: &CliContext,
    pen: Option<String>,
    msg_id_hex: String,
    out_path: PathBuf,
    force: bool,
) -> anyhow::Result<()> {
    let msg_id = parse_msg_id_hex(&msg_id_hex)?;
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let now_unix = unix_now_secs();
    if let Err(err) = sweep_expired_doors(&store, &keychain) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors before read-secret");
    }
    if let Err(err) = sweep_expired_sealed_secrets(&store, &rec.group_id, now_unix) {
        tracing::warn!(
            pen = %rec.pen_slug,
            %err,
            "failed sweeping expired sealed secrets before read-secret"
        );
    }
    let master_seed = load_master_seed_readonly(&keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;
    let (state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id).await?;
    let device_kp = load_device_hybrid_kem(&keychain, rec.group_id)?;

    let bytes_written = consume_secret_drop_to_file(
        &store,
        &state,
        &sk_device.public_key(),
        &device_kp,
        &msg_id,
        &out_path,
        now_unix,
        force,
    )?;

    if ctx.json {
        let json = serde_json::json!({
            "pen": rec.pen_slug,
            "msg_id": hex::encode(msg_id),
            "out_path": out_path.display().to_string(),
            "bytes_written": bytes_written,
            "deleted_from_inbox": true,
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        println!(
            "wrote {bytes_written} secret byte(s) to '{}' (mode 0600) and deleted sealed envelope {}",
            out_path.display(),
            hex::encode(msg_id)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{Ed25519SecretKey, MemberProfile};

    #[test]
    fn format_inbox_display_visibly_escapes_osc52_and_bidi_and_hides_raw_blobs() {
        let sender_sk = Ed25519SecretKey::generate().unwrap();
        let sender_hex = sender_sk.public_key().to_hex();
        let mut dir = DirectorySnapshot::default();
        dir.members.insert(
            sender_sk.public_key(),
            MemberProfile {
                handle: "alice\u{202e}".to_owned(),
                device_name: "laptop".to_owned(),
            },
        );

        let entries = vec![InboxEntry {
            kind: InboxKind::DirectText,
            sender_pubkey_hex: sender_hex.clone(),
            msg_id_hex: "01".repeat(16),
            sent_at_unix: 1_750_000_000,
            received_at_unix: 1_750_000_001,
            shout_seq: None,
            // OSC 52 clipboard injection + BiDi override
            body_text: "hi \x1b]52;c;ZXZpbA==\x07 world \u{202e}spoof".to_owned(),
        }];
        let secrets = vec![SealedSecretIndexEntry {
            sender_pubkey_hex: sender_hex.clone(),
            msg_id_hex: "aa".repeat(16),
            expires_at_unix: 1_750_604_800,
        }];
        let agent_results = vec![AgentResultMeta {
            sender_pubkey_hex: sender_hex,
            msg_id_hex: "bb".repeat(16),
            sent_at_unix: 1_750_000_010,
            received_at_unix: 1_750_000_011,
            expires_at_unix: 1_750_604_811,
            byte_len: 512,
            app: None,
            content_type: None,
        }];

        let rendered = format_inbox_display(
            "pen\x1b[31m",
            &entries,
            &secrets,
            &agent_results,
            Some(&dir),
        );

        // Must NOT contain raw ESC, BEL, or BiDi override.
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains('\u{202e}'));

        // Must VISIBLY escape them (never silently delete!).
        assert!(rendered.contains("\\u{1b}]52;c;ZXZpbA==\\u{7}"));
        assert!(rendered.contains("\\u{202e}"));
        assert!(rendered.contains("pen\\u{1b}[31m"));

        // Must render SecretDrop and AgentResult strictly as metadata.
        assert!(rendered.contains("[sealed secret "));
        assert!(rendered.contains("hogman inbox read-secret "));
        assert!(rendered.contains("[agent result "));
        assert!(rendered.contains("512 bytes"));
    }

    #[test]
    fn cc12_resolve_sender_label_non_ascii_does_not_panic_on_truncation() {
        // Byte offset 12 lands inside a multi-byte UTF-8 codepoint for all of these inputs.
        for non_ascii in [
            "🔥".repeat(8),
            "é".repeat(10),
            "a🔥b🔥c🔥d🔥e🔥f🔥".to_owned(),
            "日本語の公開鍵テスト文字列".to_owned(),
        ] {
            let label = resolve_sender_label(&non_ascii, None);
            assert!(!label.is_empty());

            let entries = vec![InboxEntry {
                kind: InboxKind::DirectText,
                sender_pubkey_hex: non_ascii,
                msg_id_hex: "01".repeat(16),
                sent_at_unix: 1_750_000_000,
                received_at_unix: 1_750_000_001,
                shout_seq: None,
                body_text: "hello".to_owned(),
            }];
            let rendered = format_inbox_display("testpen", &entries, &[], &[], None);
            assert!(rendered.contains("hello"));
        }
    }
}
