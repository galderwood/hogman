//! CLI command handlers for `hogman msg`, `hogman shout`, and `hogman inbox`.
//!
//! Security rules (Draft v5):
//! - **Display rule (`S2`):** EVERY peer-controlled string (message text, app namespace, sender
//!   handle, `pen_slug`, rejection reason) is rendered exclusively through
//!   [`sanitize_cli_display`], visibly escaping OSC 52, ANSI escapes, BiDi overrides, and control
//!   characters without deleting or silently truncating.
//! - Non-`"dm"` / non-`"shout"` app envelopes are shown strictly as metadata in inbox listings
//!   and `--watch` plain mode; raw payload bytes are NEVER dumped to a TTY or logs.

use std::collections::HashSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use hogman_dag::pobox::{
    MAX_DIRECT_ENVELOPE_BYTES, MAX_SHOUT_ENVELOPE_BYTES, POBOX_APP_DM, POBOX_APP_SHOUT,
    validate_app_namespace,
};
use hogman_dag::{DirectorySnapshot, Ed25519PublicKey, GroupId, derive_pen_transport_key};
use tokio_util::sync::CancellationToken;

use crate::config::{load_configured_proxy, resolve_effective_pen_arg};
use crate::daemon::{
    DEFAULT_DAEMON_SYNC_INTERVAL, DaemonEvent, DaemonEventBus, DaemonLockGuard, EventsConsumer,
    default_ipc_socket_path, start_standalone_pobox_sync, subscribe_events_via_daemon_ipc,
};
use crate::ops::pobox::{
    EnvelopeView, RecipientTarget, SendDirectOutcome, SendShoutOutcome, load_or_hydrate_directory,
    lookup_local_envelope, parse_msg_id_hex, project_envelope_meta, query_local_envelopes,
    send_direct_envelope, send_shout_envelope, sync_direct_inbox, sync_shouts,
    sync_shouts_with_options,
};
use crate::ops::pobox_door::sweep_expired_doors;
use crate::ops::{
    load_device_hybrid_kem, load_master_seed_readonly, load_or_unwrap_verified_pen_gmk,
    load_owner_secret_key, load_verified_pen_gmk, resolve_pen, sync_authority_state_from_registry,
    unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, EnvelopeLane, PenLifecycleStatus, PoboxEnvelopeStore,
    atomic_write_private_user_path, open_hot_keychain, reset_clock_watermark,
    write_private_file_exclusive,
};

use super::knock::{PromptOutcome, StdApproveIo, prompt_exact_token};
use super::runtime::wait_for_shutdown_signal;
use super::stream::resolve_stream_peer_arg;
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

/// Renders inbox messages (`"dm"` / `"shout"`) and custom `--app` envelope metadata with every
/// peer-controlled string passed exclusively through [`sanitize_cli_display`].
///
/// Never renders raw bytes for custom app envelopes.
pub fn format_inbox_display(
    pen_slug: &str,
    envelopes: &[EnvelopeView],
    dir: Option<&DirectorySnapshot>,
) -> String {
    let safe_pen = sanitize_cli_display(pen_slug);
    if envelopes.is_empty() {
        return format!("Inbox — {safe_pen} (empty)");
    }

    let mut human_lines: Vec<String> = Vec::new();
    let mut app_lines: Vec<String> = Vec::new();

    for env in envelopes {
        let sender = env
            .sender_handle
            .as_deref()
            .map(|h| format!("@{}", sanitize_cli_display(h)))
            .unwrap_or_else(|| resolve_sender_label(&env.sender_peer_id, dir));
        let when = style::format_unix_brief(env.sent_at_unix);

        if env.app == POBOX_APP_DM && env.lane == EnvelopeLane::Direct {
            let safe_body = match env.text.as_deref() {
                Some(t) => sanitize_cli_display(t),
                None => format!("<binary {} bytes>", env.byte_len),
            };
            human_lines.push(format!("  [dm] {sender} ({when}): {safe_body}"));
        } else if env.app == POBOX_APP_SHOUT && env.lane == EnvelopeLane::Shout {
            let tag = match (env.pinned, env.shout_seq) {
                (true, Some(seq)) => format!("[pinned #{seq}]"),
                (true, None) => "[pinned]".to_owned(),
                (false, Some(seq)) => format!("[shout #{seq}]"),
                (false, None) => "[shout]".to_owned(),
            };
            let safe_body = match env.text.as_deref() {
                Some(t) => sanitize_cli_display(t),
                None => format!("<binary {} bytes>", env.byte_len),
            };
            human_lines.push(format!("  {tag} {sender} ({when}): {safe_body}"));
        } else {
            let safe_app = sanitize_cli_display(&env.app);
            let safe_id = sanitize_cli_display(&env.msg_id);
            let safe_sender_pk = sanitize_cli_display(&env.sender_peer_id);
            app_lines.push(format!(
                "  [{safe_app} {safe_id} — {} bytes from {sender} ({when})]\n    hogman inbox read --sender {safe_sender_pk} {safe_id}",
                env.byte_len
            ));
        }
    }

    let mut sections: Vec<String> = Vec::new();
    let mut main_section = format!("Inbox — {safe_pen}");
    for line in human_lines {
        main_section.push('\n');
        main_section.push_str(&line);
    }
    sections.push(main_section);

    if !app_lines.is_empty() {
        let mut block = String::from("App envelopes:");
        for line in app_lines {
            block.push('\n');
            block.push_str(&line);
        }
        sections.push(block);
    }

    sections.join("\n\n")
}

/// Parsed arguments passed from `Commands::Msg` into [`run_msg`].
#[derive(Debug, Clone)]
pub(super) struct MsgCommandArgs {
    pub args: Vec<String>,
    pub pen: Option<String>,
    pub peer: Option<String>,
    pub app: Option<String>,
    pub stdin: bool,
    pub file: Option<PathBuf>,
}

/// Source of raw bytes for `--peer` payloads (`inline`, `--stdin`, or `--file`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MsgPayloadSource {
    Inline(String),
    Stdin,
    File(PathBuf),
}

/// Disambiguated `hogman msg` invocation mode (`DX-08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedMsgInvocation {
    HandleDm {
        recipient: String,
        text: String,
    },
    PeerEnvelope {
        peer: String,
        app: String,
        source: MsgPayloadSource,
    },
}

/// Resolves the `hogman msg` positional + flag grammar fail-closed (`DX-08`):
/// - With `--peer`: accepts 0 or 1 positional payload (2+ is an error); `--stdin`, `--file`,
///   and inline payload are mutually exclusive; `--app` defaults to `"dm"`.
/// - Without `--peer`: `--app`, `--stdin`, and `--file` are rejected; positional 0 is
///   `<recipient>` and positional 1 is `<text>` (sent with `app = "dm"`).
pub(crate) fn parse_msg_invocation(
    args: Vec<String>,
    peer: Option<String>,
    app: Option<String>,
    stdin: bool,
    file: Option<PathBuf>,
) -> anyhow::Result<ParsedMsgInvocation> {
    if let Some(peer_sel) = peer {
        if args.len() > 1 {
            bail!(
                "too many positional arguments ({}) with --peer (expected at most 1 inline payload)",
                args.len()
            );
        }
        let inline = args.into_iter().next();
        let app_ns = app.unwrap_or_else(|| POBOX_APP_DM.to_owned());
        validate_app_namespace(&app_ns)?;
        let source = resolve_single_payload_source(inline, stdin, file)?;
        return Ok(ParsedMsgInvocation::PeerEnvelope {
            peer: peer_sel,
            app: app_ns,
            source,
        });
    }

    if app.is_some() {
        bail!("--app requires --peer <64-hex | @handle/device>");
    }
    if stdin || file.is_some() {
        bail!("--stdin and --file require --peer");
    }

    let mut iter = args.into_iter();
    let Some(recipient) = iter.next() else {
        bail!(
            "usage: `hogman msg <recipient> <text>` or `hogman msg --peer <peer> [--app <ns>] (<payload> | --stdin | --file <path>)`"
        );
    };
    let Some(text) = iter.next() else {
        bail!("message text is required");
    };
    if iter.next().is_some() {
        bail!("too many positional arguments for `hogman msg <recipient> <text>`");
    }

    Ok(ParsedMsgInvocation::HandleDm { recipient, text })
}

fn resolve_single_payload_source(
    inline: Option<String>,
    stdin: bool,
    file: Option<PathBuf>,
) -> anyhow::Result<MsgPayloadSource> {
    let count = usize::from(inline.is_some()) + usize::from(stdin) + usize::from(file.is_some());
    match count {
        0 => bail!("payload is required: pass inline '<payload>', --stdin, or --file <path>"),
        1 => {
            if let Some(text) = inline {
                Ok(MsgPayloadSource::Inline(text))
            } else if stdin {
                Ok(MsgPayloadSource::Stdin)
            } else {
                Ok(MsgPayloadSource::File(file.expect("counted 1")))
            }
        }
        _ => bail!("specify only one of inline payload, --stdin, or --file"),
    }
}

/// Reads at most `max_bytes` from `reader`, failing closed (`D-56`, never truncating) if
/// `reader` yields more than `max_bytes` bytes.
pub(crate) fn read_bounded_payload_reader<R: std::io::Read>(
    mut reader: R,
    max_bytes: usize,
    label: &str,
) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading {label}"))?;
    if buf.len() > max_bytes {
        bail!("{label} exceeds maximum {max_bytes} bytes (never truncated)");
    }
    Ok(buf)
}

/// Reads a local payload file with `O_NOFOLLOW | O_NONBLOCK` (on Unix) and symlink/regular-file
/// checks, rejecting files exceeding `max_bytes` fail-closed (never truncating).
pub(crate) fn read_bounded_payload_file(path: &Path, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    let sym = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed inspecting payload file '{}'", path.display()))?;
    if sym.file_type().is_symlink() || !sym.file_type().is_file() {
        bail!(
            "refusing symlink or non-regular payload file '{}'",
            path.display()
        );
    }
    if sym.len() > max_bytes as u64 {
        bail!(
            "payload file '{}' ({} bytes) exceeds maximum {max_bytes} bytes (never truncated)",
            path.display(),
            sym.len()
        );
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("failed opening payload file '{}'", path.display()))?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!("refusing non-regular payload file '{}'", path.display());
    }
    read_bounded_payload_reader(file, max_bytes, &format!("payload file '{}'", path.display()))
}

fn load_payload_bytes(source: &MsgPayloadSource, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    match source {
        MsgPayloadSource::Inline(s) => {
            if s.len() > max_bytes {
                bail!(
                    "inline payload ({} bytes) exceeds maximum {max_bytes} bytes (never truncated)",
                    s.len()
                );
            }
            Ok(s.as_bytes().to_vec())
        }
        MsgPayloadSource::Stdin => {
            read_bounded_payload_reader(std::io::stdin().lock(), max_bytes, "stdin payload")
        }
        MsgPayloadSource::File(path) => read_bounded_payload_file(path, max_bytes),
    }
}

/// CLI entrypoint for `hogman msg` (handle DM OR `--peer` / `--app` single-device envelope).
pub(super) async fn run_msg(ctx: &CliContext, cmd: MsgCommandArgs) -> anyhow::Result<()> {
    let reads_stdin = cmd.stdin;
    let parsed = parse_msg_invocation(cmd.args, cmd.peer, cmd.app, cmd.stdin, cmd.file)?;

    // Fail-closed local payload + namespace validation BEFORE opening network connections.
    enum PreparedSend {
        HandleDm {
            recipient: String,
            payload: Vec<u8>,
        },
        PeerEnvelope {
            peer_selector: String,
            app: String,
            payload: Vec<u8>,
        },
    }

    let prepared = match parsed {
        ParsedMsgInvocation::HandleDm { recipient, text } => {
            if text.len() > MAX_DIRECT_ENVELOPE_BYTES {
                bail!(
                    "message text ({} bytes) exceeds maximum {MAX_DIRECT_ENVELOPE_BYTES} bytes (never truncated)",
                    text.len()
                );
            }
            PreparedSend::HandleDm {
                recipient,
                payload: text.into_bytes(),
            }
        }
        ParsedMsgInvocation::PeerEnvelope { peer, app, source } => {
            let payload = load_payload_bytes(&source, MAX_DIRECT_ENVELOPE_BYTES)?;
            if app == POBOX_APP_DM && std::str::from_utf8(&payload).is_err() {
                bail!("message text for app '{POBOX_APP_DM}' must be valid UTF-8 (pass --app <namespace> for binary payloads)");
            }
            PreparedSend::PeerEnvelope {
                peer_selector: peer,
                app,
                payload,
            }
        }
    };

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let resolved_pen = if reads_stdin {
        resolve_effective_pen_arg(&store, &ctx.config, cmd.pen.as_deref(), true)?
    } else {
        ctx.resolve_effective_pen_or_pick(&store, cmd.pen.as_deref(), true)?
    };
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let now_unix = unix_now_secs();
    if let Err(err) = sweep_expired_doors(&store, &keychain) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors before send");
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

    let (display_recipient, app_sent, outcome) = match prepared {
        PreparedSend::HandleDm { recipient, payload } => {
            let out = send_direct_envelope(
                &client,
                &sk_device,
                &state,
                Some(&dir),
                RecipientTarget::Handle(recipient.clone()),
                POBOX_APP_DM,
                payload,
                now_unix,
            )
            .await?;
            (recipient, POBOX_APP_DM.to_owned(), out)
        }
        PreparedSend::PeerEnvelope {
            peer_selector,
            app,
            payload,
        } => {
            let resolved = resolve_stream_peer_arg(&state, Some(&dir), &peer_selector, false)?;
            let out = send_direct_envelope(
                &client,
                &sk_device,
                &state,
                Some(&dir),
                RecipientTarget::Device(resolved.peer_id),
                &app,
                payload,
                now_unix,
            )
            .await?;
            (resolved.peer_id.to_hex(), app, out)
        }
    };

    if ctx.json {
        let json = serde_json::json!({
            "pen": rec.pen_slug,
            "recipient": display_recipient,
            "app": app_sent,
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
        println!("{}", format_send_direct_summary(&display_recipient, &outcome));
    }
    Ok(())
}

/// CLI entrypoint for `hogman shout [--pen <pen>] [--pin] [--app <ns>] <text>`.
pub(super) async fn run_shout(
    ctx: &CliContext,
    pen: Option<String>,
    pinned: bool,
    app: Option<String>,
    text: String,
) -> anyhow::Result<()> {
    let app_ns = app.unwrap_or_else(|| POBOX_APP_SHOUT.to_owned());
    validate_app_namespace(&app_ns)?;
    if text.len() > MAX_SHOUT_ENVELOPE_BYTES {
        bail!(
            "shout payload ({} bytes) exceeds maximum {MAX_SHOUT_ENVELOPE_BYTES} bytes (never truncated)",
            text.len()
        );
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let now_unix = unix_now_secs();
    if let Err(err) = sweep_expired_doors(&store, &keychain) {
        tracing::warn!(pen = %rec.pen_slug, %err, "failed sweeping expired PO Box doors before shout");
    }
    let sk_sender = if pinned {
        let owner = crate::state::open_owner_vault_with_cache(
            &ctx.state_dir,
            std::sync::Arc::new(crate::state::OwnerUnlockCache::new()),
        )?;
        let pw_source =
            super::owner_unlock::PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);
        super::owner_unlock::reconcile_and_unlock_pen_record(
            &mut store,
            &owner,
            rec.group_id,
            true,
            &pw_source,
        )?;
        load_owner_secret_key(&owner, rec.group_id)?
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

    let outcome = send_shout_envelope(
        &client,
        &sk_sender,
        &state,
        &gmk,
        &app_ns,
        text.into_bytes(),
        pinned,
        now_unix,
    )
    .await?;

    if ctx.json {
        let json = serde_json::json!({
            "pen": rec.pen_slug,
            "app": app_ns,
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

/// CLI entrypoint for `hogman inbox [--pen <pen>] [--app <ns>]` (and hidden `--reset-clock-guard`).
pub(super) async fn run_inbox(
    ctx: &CliContext,
    pen: Option<String>,
    app_filter: Option<String>,
    reset_clock_guard: bool,
) -> anyhow::Result<()> {
    if let Some(ref app) = app_filter {
        validate_app_namespace(app)?;
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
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
                                "shout sync failed after pen sync (showing cached local state): {}",
                                sanitize_cli_display(&err.to_string())
                            ));
                        }
                    }
                    Err(err) => {
                        tracing::warn!(pen = %rec.pen_slug, %err, "failed reloading/unwrapping verified GMK after Layer-0 resync");
                        sync_warnings.push(format!(
                            "failed unlocking pen encryption key after pen sync; shout sync skipped ({})",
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
                "failed unlocking pen encryption key; shout sync skipped ({})",
                sanitize_cli_display(&err.to_string())
            ));
        }
    }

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

    let envelopes = query_local_envelopes(
        &ctx.state_dir,
        &rec.group_id,
        &rec.pen_slug,
        display_dir.as_ref(),
        None,
        app_filter.as_deref(),
        None,
        None,
    )?;

    if ctx.json {
        let mut json = serde_json::json!({
            "pen": rec.pen_slug,
            "messages": envelopes,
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
            format_inbox_display(&rec.pen_slug, &envelopes, display_dir.as_ref())
        );
    }
    Ok(())
}

/// CLI arguments for `hogman inbox --watch`.
#[derive(Debug, Clone)]
pub(crate) struct InboxWatchArgs {
    pub pen: Option<String>,
    pub app: Option<String>,
    pub shouts_only: bool,
    pub from_start: bool,
    pub since: Option<String>,
    pub standalone: bool,
}

fn write_watch_item<W: std::io::Write>(
    writer: &mut W,
    view: &EnvelopeView,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        // Strictly compact single-line NDJSON (`DX-08`) — NEVER pretty-printed — flushed immediately!
        let line = serde_json::to_string(view)?;
        writeln!(writer, "{line}")?;
    } else {
        let sender = view
            .sender_handle
            .as_deref()
            .map(|h| format!("@{}", sanitize_cli_display(h)))
            .unwrap_or_else(|| {
                sanitize_cli_display(&view.sender_peer_id.chars().take(12).collect::<String>())
            });
        if view.lane == EnvelopeLane::Direct && view.app == POBOX_APP_DM {
            let text = view.text.as_deref().unwrap_or("");
            writeln!(writer, "[dm] {sender}: {}", sanitize_cli_display(text))?;
        } else if view.lane == EnvelopeLane::Shout && view.app == POBOX_APP_SHOUT {
            let text = view.text.as_deref().unwrap_or("");
            let tag = if view.pinned { "[pinned]" } else { "[shout]" };
            writeln!(writer, "{tag} {sender}: {}", sanitize_cli_display(text))?;
        } else {
            writeln!(
                writer,
                "[{} {} from {sender} — {} bytes]",
                sanitize_cli_display(&view.app),
                sanitize_cli_display(&view.msg_id),
                view.byte_len
            )?;
        }
    }
    writer.flush()?;
    Ok(())
}

fn dedup_key(view: &EnvelopeView) -> (EnvelopeLane, String, String) {
    (view.lane, view.sender_peer_id.clone(), view.msg_id.clone())
}

#[allow(clippy::too_many_arguments)]
fn emit_initial_watch_backlog<W: std::io::Write>(
    state_dir: &Path,
    group_id: &GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    app_filter: Option<&str>,
    shouts_only: bool,
    from_start: bool,
    since: Option<&str>,
    json: bool,
    writer: &mut W,
) -> anyhow::Result<HashSet<(EnvelopeLane, String, String)>> {
    let mut seen = HashSet::new();
    let lane_filter = shouts_only.then_some(EnvelopeLane::Shout);

    if from_start {
        let existing = query_local_envelopes(
            state_dir,
            group_id,
            pen_slug,
            dir,
            lane_filter,
            app_filter,
            None,
            None,
        )?;
        for item in existing {
            if seen.insert(dedup_key(&item)) {
                write_watch_item(writer, &item, json)?;
            }
        }
    } else if let Some(cursor) = since {
        let all_existing = query_local_envelopes(
            state_dir,
            group_id,
            pen_slug,
            dir,
            lane_filter,
            app_filter,
            None,
            None,
        )?;
        let replay = query_local_envelopes(
            state_dir,
            group_id,
            pen_slug,
            dir,
            lane_filter,
            app_filter,
            Some(cursor),
            None,
        )
        .map_err(|err| {
            anyhow::anyhow!("{err} (pass --from-start to replay from the beginning)")
        })?;
        for item in all_existing {
            seen.insert(dedup_key(&item));
        }
        for item in replay {
            seen.insert(dedup_key(&item));
            write_watch_item(writer, &item, json)?;
        }
    } else {
        // Cold-start default: mark already-persisted envelopes as seen without emitting so
        // only newly arriving envelopes after startup are streamed.
        let all_existing = query_local_envelopes(
            state_dir,
            group_id,
            pen_slug,
            dir,
            lane_filter,
            app_filter,
            None,
            None,
        )?;
        for item in all_existing {
            seen.insert(dedup_key(&item));
        }
    }
    Ok(seen)
}

#[allow(clippy::too_many_arguments)]
fn handle_live_daemon_event<W: std::io::Write>(
    state_dir: &Path,
    group_id: &GroupId,
    pen_slug: &str,
    app_filter: Option<&str>,
    shouts_only: bool,
    json: bool,
    ev: DaemonEvent,
    seen: &mut HashSet<(EnvelopeLane, String, String)>,
    writer: &mut W,
) -> anyhow::Result<bool> {
    let want_gid_hex = group_id.to_hex();
    if ev.group_id() != want_gid_hex {
        return Ok(true);
    }

    match ev {
        DaemonEvent::PenRevoked { .. } => Ok(false),
        DaemonEvent::PoboxDirectReceived {
            app,
            msg_id,
            sender_peer_id,
            ..
        } => {
            if shouts_only {
                return Ok(true);
            }
            if let Some(want_app) = app_filter
                && app != want_app
            {
                return Ok(true);
            }
            let key = (EnvelopeLane::Direct, sender_peer_id.clone(), msg_id.clone());
            if seen.contains(&key) {
                return Ok(true);
            }
            let dir = ClientStore::open_readonly(state_dir.to_path_buf())
                .ok()
                .and_then(|s| s.get_pen(group_id).and_then(|r| r.directory.clone()));
            if let Some(view) = lookup_local_envelope(
                state_dir,
                group_id,
                pen_slug,
                dir.as_ref(),
                &sender_peer_id,
                &msg_id,
            )? {
                seen.insert(key);
                write_watch_item(writer, &view, json)?;
            }
            Ok(true)
        }
        DaemonEvent::ShoutReceived {
            app,
            msg_id,
            sender_peer_id,
            ..
        } => {
            let effective_app = if app.is_empty() {
                POBOX_APP_SHOUT
            } else {
                app.as_str()
            };
            if let Some(want_app) = app_filter
                && effective_app != want_app
            {
                return Ok(true);
            }
            let key = (EnvelopeLane::Shout, sender_peer_id.clone(), msg_id.clone());
            if seen.contains(&key) {
                return Ok(true);
            }
            let dir = ClientStore::open_readonly(state_dir.to_path_buf())
                .ok()
                .and_then(|s| s.get_pen(group_id).and_then(|r| r.directory.clone()));
            if let Some(view) = lookup_local_envelope(
                state_dir,
                group_id,
                pen_slug,
                dir.as_ref(),
                &sender_peer_id,
                &msg_id,
            )? {
                seen.insert(key);
                write_watch_item(writer, &view, json)?;
            }
            Ok(true)
        }
        _ => Ok(true),
    }
}

/// Core testable runner for `hogman inbox --watch [--shouts] [--json] [--app <ns>] [--from-start | --since <cursor>] [--standalone]`.
///
/// - **Default (`!args.standalone`):** Strictly daemon-only via `<state_dir>/ipc.sock` `events`
///   op — NEVER acquires `daemon.lock`!
/// - **Explicit `args.standalone`:** Acquires `daemon.lock` fail-closed and runs its own
///   signed SSE + startup/reconnect/periodic PO Box sync loop into the single-lock local store.
pub(crate) async fn run_inbox_watch_to_writer<W: std::io::Write>(
    ctx: &CliContext,
    args: InboxWatchArgs,
    writer: &mut W,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    if let Some(ref app) = args.app {
        validate_app_namespace(app)?;
    }

    let store_ro = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store_ro, args.pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store_ro, &resolved_pen.pen)?.clone();
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!(
            "pen '{}' is not active",
            sanitize_cli_display(&rec.pen_slug)
        );
    }

    if !args.standalone {
        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        // Subscribe FIRST before scanning local store so arrivals during initial catch-up
        // are buffered on the local IPC channel and deduplicated cleanly via `seen`.
        let mut stream = subscribe_events_via_daemon_ipc(
            &ipc_sock,
            Some(rec.group_id.to_hex()),
            EventsConsumer::InboxWatch,
        )
        .await
        .map_err(|err| {
            anyhow::anyhow!(
                "hogman daemon is not running or local daemon IPC '{}' is unavailable ({err}); start `hogman daemon` or pass `--standalone` for headless mode without a daemon",
                sanitize_cli_display(&ipc_sock.display().to_string())
            )
        })?;

        let mut seen = emit_initial_watch_backlog(
            &ctx.state_dir,
            &rec.group_id,
            &rec.pen_slug,
            rec.directory.as_ref(),
            args.app.as_deref(),
            args.shouts_only,
            args.from_start,
            args.since.as_deref(),
            ctx.json,
            writer,
        )?;

        loop {
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                ev = stream.next_event() => ev?,
            };
            let Some(ev) = next else {
                return Ok(());
            };
            if !handle_live_daemon_event(
                &ctx.state_dir,
                &rec.group_id,
                &rec.pen_slug,
                args.app.as_deref(),
                args.shouts_only,
                ctx.json,
                ev,
                &mut seen,
                writer,
            )? {
                return Ok(());
            }
        }
    }

    // Explicit `--standalone` mode: acquire exclusive `daemon.lock` fail-closed.
    let Some(_standalone_lock) =
        DaemonLockGuard::try_acquire_for_standalone_stream(&ctx.state_dir)?
    else {
        bail!(
            "daemon.lock is already held by hogman daemon or another standalone process; omit `--standalone` to watch through the running daemon"
        );
    };

    let mut seen = emit_initial_watch_backlog(
        &ctx.state_dir,
        &rec.group_id,
        &rec.pen_slug,
        rec.directory.as_ref(),
        args.app.as_deref(),
        args.shouts_only,
        args.from_start,
        args.since.as_deref(),
        ctx.json,
        writer,
    )?;

    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let master_seed = load_master_seed_readonly(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    let proxy = load_configured_proxy(&ctx.state_dir, ctx.allow_insecure_http)?;

    let bus = DaemonEventBus::new();
    let mut rx = bus.subscribe();
    let _sync_handle = start_standalone_pobox_sync(
        ctx.state_dir.clone(),
        rec.group_id,
        rec.registry_url.clone(),
        proxy,
        sk_transport,
        rec.head_seq,
        ctx.allow_insecure_http,
        DEFAULT_DAEMON_SYNC_INTERVAL,
        bus,
        cancel.clone(),
    );

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        if !handle_live_daemon_event(
                            &ctx.state_dir,
                            &rec.group_id,
                            &rec.pen_slug,
                            args.app.as_deref(),
                            args.shouts_only,
                            ctx.json,
                            ev,
                            &mut seen,
                            writer,
                        )? {
                            return Ok(());
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
                    | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// CLI entrypoint for `hogman inbox --watch`.
pub(super) async fn run_inbox_watch(ctx: &CliContext, args: InboxWatchArgs) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let sig_cancel = cancel.clone();
    let sig_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        sig_cancel.cancel();
    });
    let mut stdout = std::io::stdout();
    let res = run_inbox_watch_to_writer(ctx, args, &mut stdout, cancel).await;
    sig_task.abort();
    res
}

/// CLI entrypoint for `hogman inbox --shouts [--json] [--app <ns>] [--since <cursor>] [--pen <slug>]`.
pub(super) async fn run_inbox_shouts(
    ctx: &CliContext,
    pen: Option<String>,
    app_filter: Option<String>,
    since: Option<String>,
) -> anyhow::Result<()> {
    if let Some(ref app) = app_filter {
        validate_app_namespace(app)?;
    }

    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();

    let shouts = query_local_envelopes(
        &ctx.state_dir,
        &rec.group_id,
        &rec.pen_slug,
        rec.directory.as_ref(),
        Some(EnvelopeLane::Shout),
        app_filter.as_deref(),
        since.as_deref(),
        None,
    )?;

    if ctx.json {
        let next_cursor = shouts.last().map(|s| s.cursor.clone());
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "shouts": shouts,
            "next_cursor": next_cursor,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else if shouts.is_empty() {
        println!(
            "Shouts — {} (empty)",
            sanitize_cli_display(&rec.pen_slug)
        );
    } else {
        println!("Shouts — {}", sanitize_cli_display(&rec.pen_slug));
        for s in &shouts {
            let sender = s
                .sender_handle
                .as_deref()
                .map(|h| format!("@{}", sanitize_cli_display(h)))
                .unwrap_or_else(|| {
                    sanitize_cli_display(&s.sender_peer_id.chars().take(12).collect::<String>())
                });
            let tag = match (s.pinned, s.shout_seq) {
                (true, Some(seq)) => format!("[pinned #{seq}]"),
                (true, None) => "[pinned]".to_owned(),
                (false, Some(seq)) => format!("[shout #{seq}]"),
                (false, None) => "[shout]".to_owned(),
            };
            let when = style::format_unix_brief(s.sent_at_unix);
            if s.app == POBOX_APP_SHOUT {
                let body = s.text.as_deref().unwrap_or("");
                println!("  {tag} {sender} ({when}): {}", sanitize_cli_display(body));
            } else {
                println!(
                    "  {tag} [{}] {sender} ({when}): <{} bytes; inspect with `hogman inbox read`>",
                    sanitize_cli_display(&s.app),
                    s.byte_len
                );
            }
        }
    }
    Ok(())
}

fn resolve_inbox_sender_arg(
    store: &ClientStore,
    rec: &crate::state::PenClientRecord,
    raw_sender: &str,
) -> anyhow::Result<Ed25519PublicKey> {
    let trimmed = raw_sender.trim();
    if trimmed.is_empty() {
        bail!("--sender must not be empty (expected 64-hex peer_id or @handle/device)");
    }
    // Accept an exact 64-hex peer_id directly (works even if the sender was later revoked
    // or if local authority log hasn't been synced yet).
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let pk = Ed25519PublicKey::from_hex(&trimmed.to_ascii_lowercase())?;
        pk.validate()?;
        return Ok(pk);
    }
    // Otherwise resolve `@handle/device` using the exact same single-device helper as
    // `hogman msg --peer` / `hogman dial --peer` (failing closed on bare/ambiguous handles).
    let state = store
        .load_pen_authority_log_readonly(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no local pen state found for '{}' to resolve '{}'; run `hogman sync` first or pass a 64-hex device ID",
                sanitize_cli_display(&rec.pen_slug),
                sanitize_cli_display(trimmed),
            )
        })?;
    let resolved = resolve_stream_peer_arg(&state, rec.directory.as_ref(), trimmed, false)?;
    Ok(resolved.peer_id)
}

/// Renders one [`EnvelopeView`] for human terminal output with every peer-controlled metadata
/// field and UTF-8 text body sanitized through [`sanitize_cli_display`].
///
/// Non-UTF-8 payloads never dump raw bytes to stdout, printing
/// `<binary N bytes; pass --json for payload_b64 or --out <path>>` instead.
pub fn format_envelope_read_display(view: &EnvelopeView) -> String {
    let sender_line = match (&view.sender_handle, &view.sender_device_name) {
        (Some(h), Some(d)) => format!(
            "@{} ({}) [{}]",
            sanitize_cli_display(h),
            sanitize_cli_display(d),
            sanitize_cli_display(&view.sender_peer_id)
        ),
        (Some(h), None) => format!(
            "@{} [{}]",
            sanitize_cli_display(h),
            sanitize_cli_display(&view.sender_peer_id)
        ),
        _ => sanitize_cli_display(&view.sender_peer_id),
    };
    let lane_label = match view.lane {
        EnvelopeLane::Direct => "direct",
        EnvelopeLane::Shout => "shout",
    };
    let received_label = style::format_unix_brief(view.received_at_unix);

    let body_section = match view.text.as_deref() {
        Some(text) => text
            .lines()
            .map(sanitize_cli_display)
            .collect::<Vec<_>>()
            .join("\n"),
        None => format!(
            "<binary {} bytes; pass --json for payload_b64 or --out <path>>",
            view.byte_len
        ),
    };

    format!(
        "Pen:        {}\nLane:       {lane_label}\nApp:        {}\nMessage ID: {}\nSender:     {sender_line}\nReceived:   {received_label}\nBytes:      {}\n\n{body_section}",
        sanitize_cli_display(&view.pen),
        sanitize_cli_display(&view.app),
        sanitize_cli_display(&view.msg_id),
        view.byte_len,
    )
}

/// CLI entrypoint for `hogman inbox read --sender <64-hex|@handle/device> <msg_id> [--pen <slug>] [--out <path>] [--json]`.
///
/// Reads a locally persisted PO Box envelope without deleting it (callers explicitly run
/// `hogman inbox delete` to zero-wipe and tombstone `replay.json`).
pub(super) async fn run_inbox_read(
    ctx: &CliContext,
    pen: Option<String>,
    sender_arg: String,
    msg_id_hex: String,
    out_path: Option<PathBuf>,
    force: bool,
) -> anyhow::Result<()> {
    let msg_id = parse_msg_id_hex(&msg_id_hex)?;
    let msg_id_lower = hex::encode(msg_id);

    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let sender_pk = resolve_inbox_sender_arg(&store, &rec, &sender_arg)?;
    let sender_lower = sender_pk.to_hex();

    let env_store = PoboxEnvelopeStore::new(&ctx.state_dir, rec.group_id);
    let now_unix = unix_now_secs().max(0) as u64;
    let _ = env_store.sweep_expired(now_unix)?;

    let Some(meta) = env_store
        .list()?
        .into_iter()
        .find(|m| m.sender_pubkey_hex == sender_lower && m.msg_id_hex == msg_id_lower)
    else {
        bail!(
            "envelope {msg_id_lower} from sender {sender_lower} not found in pen '{}'",
            sanitize_cli_display(&rec.pen_slug)
        );
    };

    if let Some(target_path) = out_path {
        let raw = env_store
            .load_payload(&sender_lower, &msg_id)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "payload file for envelope {msg_id_lower} from sender {sender_lower} is missing"
                )
            })?;
        if force {
            atomic_write_private_user_path(&target_path, &raw)?;
        } else {
            write_private_file_exclusive(&target_path, &raw)?;
        }
        if ctx.json {
            let json = serde_json::json!({
                "pen": rec.pen_slug,
                "app": meta.app,
                "sender_peer_id": sender_lower,
                "msg_id": msg_id_lower,
                "out_path": target_path.display().to_string(),
                "bytes_written": raw.len(),
            });
            println!("{}", serde_json::to_string_pretty(&json)?);
        } else {
            println!(
                "Wrote {} byte(s) to '{}' (mode 0600).",
                raw.len(),
                target_path.display()
            );
        }
        return Ok(());
    }

    let view = project_envelope_meta(&env_store, &rec.pen_slug, rec.directory.as_ref(), &meta);
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&view)?);
    } else {
        println!("{}", format_envelope_read_display(&view));
    }
    Ok(())
}

/// CLI entrypoint for `hogman inbox delete --sender <64-hex|@handle/device> <msg_id> [--pen <slug>]`.
pub(super) async fn run_inbox_delete(
    ctx: &CliContext,
    pen: Option<String>,
    sender_arg: String,
    msg_id_hex: String,
) -> anyhow::Result<()> {
    let msg_id = parse_msg_id_hex(&msg_id_hex)?;

    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let sender_pk = resolve_inbox_sender_arg(&store, &rec, &sender_arg)?;

    let env_store = PoboxEnvelopeStore::new(&ctx.state_dir, rec.group_id);
    let deleted = env_store.delete(&sender_pk, &msg_id)?;
    if !deleted {
        bail!(
            "envelope {} from sender {} not found in pen '{}'",
            hex::encode(msg_id),
            sender_pk.to_hex(),
            sanitize_cli_display(&rec.pen_slug)
        );
    }

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "deleted": true,
                "pen": rec.pen_slug,
                "sender_peer_id": sender_pk.to_hex(),
                "msg_id": hex::encode(msg_id),
            }))?
        );
    } else {
        println!(
            "Deleted local envelope {} from {} in pen '{}' (zero-wiped and tombstoned in replay.json).",
            hex::encode(msg_id),
            sender_pk.to_hex(),
            sanitize_cli_display(&rec.pen_slug)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{Ed25519SecretKey, MemberProfile};

    #[test]
    fn format_inbox_display_visibly_escapes_osc52_and_bidi_and_hides_raw_app_blobs() {
        let sender_sk = Ed25519SecretKey::generate().unwrap();
        let sender_hex = sender_sk.public_key().to_hex();
        let mut dir = DirectorySnapshot::default();
        dir.members.insert(
            sender_sk.public_key(),
            MemberProfile {
                handle: "alice\u{202e}".to_owned(),
                device_name: "laptop".to_owned(),
                member_id: None,
            },
        );

        let envelopes = vec![
            EnvelopeView {
                lane: EnvelopeLane::Direct,
                pen: "pen\x1b[31m".to_owned(),
                app: POBOX_APP_DM.to_owned(),
                msg_id: "01".repeat(16),
                sender_peer_id: sender_hex.clone(),
                sender_handle: None,
                sender_device_name: None,
                sent_at_unix: 1_750_000_000,
                received_at_unix: 1_750_000_001,
                expires_at_unix: 1_750_604_801,
                shout_seq: None,
                pinned: false,
                byte_len: 42,
                text: Some("hi \x1b]52;c;ZXZpbA==\x07 world \u{202e}spoof".to_owned()),
                payload_b64: None,
                cursor: "c1".to_owned(),
            },
            EnvelopeView {
                lane: EnvelopeLane::Direct,
                pen: "pen\x1b[31m".to_owned(),
                app: "hogman.send".to_owned(),
                msg_id: "bb".repeat(16),
                sender_peer_id: sender_hex.clone(),
                sender_handle: None,
                sender_device_name: None,
                sent_at_unix: 1_750_000_010,
                received_at_unix: 1_750_000_011,
                expires_at_unix: 1_750_604_811,
                shout_seq: None,
                pinned: false,
                byte_len: 512,
                text: Some("RAW_APP_SECRET_MUST_NOT_APPEAR".to_owned()),
                payload_b64: None,
                cursor: "c2".to_owned(),
            },
        ];

        let rendered = format_inbox_display("pen\x1b[31m", &envelopes, Some(&dir));

        // Must NOT contain raw ESC, BEL, or BiDi override.
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains('\u{202e}'));

        // Must VISIBLY escape them (never silently delete!).
        assert!(rendered.contains("\\u{1b}]52;c;ZXZpbA==\\u{7}"));
        assert!(rendered.contains("\\u{202e}"));
        assert!(rendered.contains("pen\\u{1b}[31m"));

        // Must render custom app envelopes strictly as metadata without raw payload or read-secret.
        assert!(rendered.contains("[hogman.send "));
        assert!(rendered.contains("512 bytes"));
        assert!(rendered.contains(&format!("hogman inbox read --sender {sender_hex} ")));
        assert!(!rendered.contains("RAW_APP_SECRET_MUST_NOT_APPEAR"));
        assert!(!rendered.contains("read-secret"));
    }

    #[test]
    fn cc12_resolve_sender_label_non_ascii_does_not_panic_on_truncation() {
        for non_ascii in [
            "🔥".repeat(8),
            "é".repeat(10),
            "a🔥b🔥c🔥d🔥e🔥f🔥".to_owned(),
            "日本語の公開鍵テスト文字列".to_owned(),
        ] {
            let label = resolve_sender_label(&non_ascii, None);
            assert!(!label.is_empty());

            let envelopes = vec![EnvelopeView {
                lane: EnvelopeLane::Direct,
                pen: "testpen".to_owned(),
                app: POBOX_APP_DM.to_owned(),
                msg_id: "01".repeat(16),
                sender_peer_id: non_ascii,
                sender_handle: None,
                sender_device_name: None,
                sent_at_unix: 1_750_000_000,
                received_at_unix: 1_750_000_001,
                expires_at_unix: 1_750_604_801,
                shout_seq: None,
                pinned: false,
                byte_len: 5,
                text: Some("hello".to_owned()),
                payload_b64: None,
                cursor: "c".to_owned(),
            }];
            let rendered = format_inbox_display("testpen", &envelopes, None);
            assert!(rendered.contains("hello"));
        }
    }

    #[test]
    fn parse_msg_invocation_dx08_handles_peer_app_and_legacy_positionals_without_conflict() {
        use crate::cli::{Cli, Commands};
        use clap::Parser;

        // 1. `hogman msg --peer @me/box --app echo-bot/v1 '{"text":"hi"}'` parses cleanly!
        let cli = Cli::try_parse_from([
            "hogman",
            "msg",
            "--peer",
            "@me/box",
            "--app",
            "echo-bot/v1",
            r#"{"text":"hi"}"#,
        ])
        .expect("Clap must parse --peer --app with inline payload without conflict");
        match cli.command {
            Commands::Msg(m) => {
                let parsed = parse_msg_invocation(m.args, m.peer, m.app, m.stdin, m.file).unwrap();
                assert_eq!(
                    parsed,
                    ParsedMsgInvocation::PeerEnvelope {
                        peer: "@me/box".to_owned(),
                        app: "echo-bot/v1".to_owned(),
                        source: MsgPayloadSource::Inline(r#"{"text":"hi"}"#.to_owned()),
                    }
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // 2. Standard `hogman msg @alice "hello"` still parses cleanly!
        let legacy = Cli::try_parse_from(["hogman", "msg", "@alice", "hello"]).unwrap();
        match legacy.command {
            Commands::Msg(m) => {
                let parsed = parse_msg_invocation(m.args, m.peer, m.app, m.stdin, m.file).unwrap();
                assert_eq!(
                    parsed,
                    ParsedMsgInvocation::HandleDm {
                        recipient: "@alice".to_owned(),
                        text: "hello".to_owned(),
                    }
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // 3. Conflicts & removed flags fail closed:
        assert!(
            Cli::try_parse_from(["hogman", "msg", "--peer", "@me/box", "--app", "bot/v1", "--content-type", "text/plain", "hi"])
                .is_err(),
            "--content-type must be removed"
        );
        assert!(
            Cli::try_parse_from(["hogman", "msg", "@alice", "--secret-file", "/tmp/s"]).is_err(),
            "--secret-file must be removed"
        );
        assert!(
            parse_msg_invocation(
                vec!["a".to_owned(), "b".to_owned()],
                Some("@me/box".to_owned()),
                Some("bot/v1".to_owned()),
                false,
                None,
            )
            .is_err()
        );
        assert!(Cli::try_parse_from(["hogman", "msg", "--app", "bot/v1", r#"{"a":1}"#]).is_err());
        assert!(
            parse_msg_invocation(
                vec![r#"{"a":1}"#.to_owned()],
                Some("@me/box".to_owned()),
                Some("bot/v1".to_owned()),
                true,
                None,
            )
            .is_err()
        );
        assert!(
            parse_msg_invocation(
                vec![r#"{"a":1}"#.to_owned()],
                Some("@me/box".to_owned()),
                Some("bot/v1".to_owned()),
                false,
                Some(PathBuf::from("/tmp/p.json")),
            )
            .is_err()
        );

        // Oversize stdin payload rejected fail-closed without truncation (`D-56`).
        let big = vec![b'x'; MAX_DIRECT_ENVELOPE_BYTES + 1];
        assert!(
            read_bounded_payload_reader(big.as_slice(), MAX_DIRECT_ENVELOPE_BYTES, "stdin")
                .is_err()
        );
    }

    #[test]
    fn clap_parses_inbox_watch_shouts_read_and_delete_subcommands() {
        use crate::cli::{Cli, Commands, InboxCommand};
        use clap::Parser;

        // One-shot `hogman inbox --app hogman.send` works without requiring `--watch`.
        let filtered = Cli::try_parse_from(["hogman", "inbox", "--app", "hogman.send"]).unwrap();
        match filtered.command {
            Commands::Inbox(a) => {
                assert!(!a.watch);
                assert_eq!(a.app.as_deref(), Some("hogman.send"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let watch = Cli::try_parse_from([
            "hogman",
            "inbox",
            "--watch",
            "--json",
            "--app",
            "echo-bot/v1",
            "--from-start",
            "--pen",
            "dev-lab",
        ])
        .unwrap();
        assert!(watch.json);
        match watch.command {
            Commands::Inbox(a) => {
                assert!(a.watch);
                assert!(!a.shouts);
                assert!(!a.standalone);
                assert!(a.from_start);
                assert_eq!(a.app.as_deref(), Some("echo-bot/v1"));
                assert_eq!(a.pen.as_deref(), Some("dev-lab"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let shouts = Cli::try_parse_from([
            "hogman",
            "inbox",
            "--shouts",
            "--json",
            "--since",
            "5",
            "--pen",
            "dev-lab",
        ])
        .unwrap();
        match shouts.command {
            Commands::Inbox(a) => {
                assert!(a.shouts);
                assert!(!a.watch);
                assert_eq!(a.since.as_deref(), Some("5"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let read_env = Cli::try_parse_from([
            "hogman",
            "inbox",
            "read",
            "--sender",
            &"aa".repeat(32),
            &"11".repeat(16),
            "--pen",
            "dev-lab",
            "--json",
        ])
        .unwrap();
        assert!(read_env.json);
        match read_env.command {
            Commands::Inbox(a) => match a.action {
                Some(InboxCommand::Read {
                    sender,
                    msg_id,
                    pen,
                    out,
                    force,
                }) => {
                    assert_eq!(sender, "aa".repeat(32));
                    assert_eq!(msg_id, "11".repeat(16));
                    assert_eq!(pen.as_deref(), Some("dev-lab"));
                    assert!(out.is_none());
                    assert!(!force);
                }
                other => panic!("unexpected: {other:?}"),
            },
            other => panic!("unexpected: {other:?}"),
        }

        let del = Cli::try_parse_from([
            "hogman",
            "inbox",
            "delete",
            "--sender",
            &"aa".repeat(32),
            &"11".repeat(16),
            "--pen",
            "dev-lab",
        ])
        .unwrap();
        match del.command {
            Commands::Inbox(a) => match a.action {
                Some(InboxCommand::Delete {
                    sender,
                    msg_id,
                    pen,
                }) => {
                    assert_eq!(sender, "aa".repeat(32));
                    assert_eq!(msg_id, "11".repeat(16));
                    assert_eq!(pen.as_deref(), Some("dev-lab"));
                }
                other => panic!("unexpected: {other:?}"),
            },
            other => panic!("unexpected: {other:?}"),
        }

        // Retired subcommands fail closed!
        assert!(
            Cli::try_parse_from(["hogman", "inbox", "read-secret", &"11".repeat(16)]).is_err(),
            "read-secret must be removed"
        );
        assert!(
            Cli::try_parse_from([
                "hogman",
                "inbox",
                "read-result",
                "--sender",
                &"aa".repeat(32),
                &"11".repeat(16),
            ])
            .is_err(),
            "read-result must be replaced by read"
        );

        // `--watch --shouts [--from-start | --since <cursor>]` parses cleanly (`FRIC-013`).
        let watch_shouts = Cli::try_parse_from([
            "hogman",
            "inbox",
            "--watch",
            "--shouts",
            "--from-start",
            "--json",
            "--pen",
            "dev-lab",
        ])
        .expect("parse --watch --shouts --from-start");
        assert!(watch_shouts.json);
        match watch_shouts.command {
            Commands::Inbox(a) => {
                assert!(a.watch);
                assert!(a.shouts);
                assert!(a.from_start);
                assert_eq!(a.pen.as_deref(), Some("dev-lab"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Mutually exclusive flags fail closed:
        assert!(Cli::try_parse_from(["hogman", "inbox", "--shouts", "--from-start"]).is_err());
        assert!(
            Cli::try_parse_from(["hogman", "inbox", "--watch", "--from-start", "--since", "11"])
                .is_err()
        );
    }

    #[test]
    fn format_envelope_read_display_preserves_multiline_text_newlines_and_escapes_controls() {
        let view = EnvelopeView {
            lane: EnvelopeLane::Direct,
            pen: "dx-pen".to_owned(),
            app: "log-bot/v1".to_owned(),
            msg_id: "ab".repeat(16),
            sender_peer_id: "cd".repeat(32),
            sender_handle: Some("bob".to_owned()),
            sender_device_name: Some("worker".to_owned()),
            sent_at_unix: 1_750_000_000,
            received_at_unix: 1_750_000_001,
            expires_at_unix: 1_750_604_801,
            shout_seq: None,
            pinned: false,
            byte_len: 42,
            text: Some("line1 \x1b[31mred\nline2 \u{202e}spoof\nline3\roverwrite".to_owned()),
            payload_b64: Some("ZHVtbXk=".to_owned()),
            cursor: "c".to_owned(),
        };
        let rendered = format_envelope_read_display(&view);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202e}'));
        assert!(!rendered.contains('\r'));
        assert!(
            !rendered.contains("\\u{a}"),
            "real newlines must be preserved:\n{rendered}"
        );
        assert!(
            rendered.contains("line1 \\u{1b}[31mred\nline2 \\u{202e}spoof\nline3\\u{d}overwrite"),
            "rendered:\n{rendered}"
        );
    }

    #[tokio::test]
    async fn inbox_watch_default_is_daemon_only_and_never_grabs_daemon_lock() {
        use crate::config::HogmanConfig;
        use crate::daemon::is_daemon_lock_held;
        use crate::state::PenClientRecord;
        use hogman_dag::{EntryHash, GroupId};
        use url::Url;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir =
            std::env::temp_dir().join(format!("hm-watch-nolock-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        let rec = PenClientRecord::new_active(
            gid,
            EntryHash::from_bytes([0x42; 32]),
            "dev-lab".to_owned(),
            "p.hogpen.network".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            EntryHash::from_bytes([0x42; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();
        drop(store);

        let ctx = CliContext {
            state_dir: state_dir.clone(),
            using_default_state_dir: false,
            json: true,
            verbose: false,
            allow_insecure_http: false,
            password_file: None,
            config: HogmanConfig::default(),
        };
        let mut out = Vec::new();
        let err = run_inbox_watch_to_writer(
            &ctx,
            InboxWatchArgs {
                pen: Some("dev-lab".to_owned()),
                app: None,
                shouts_only: false,
                from_start: false,
                since: None,
                standalone: false,
            },
            &mut out,
            CancellationToken::new(),
        )
        .await
        .expect_err("watch without running daemon must exit non-zero");
        assert!(
            err.to_string().contains("daemon") || err.to_string().contains("ipc.sock"),
            "unexpected error: {err}"
        );
        assert!(
            !state_dir.join(crate::daemon::DAEMON_LOCK_FILE_NAME).exists()
                && !is_daemon_lock_held(&state_dir),
            "default daemon-only `hogman inbox --watch` MUST NEVER create or acquire daemon.lock!"
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn inbox_shouts_read_out_and_delete_cli_roundtrip_with_replay_tombstone() {
        use crate::config::HogmanConfig;
        use crate::state::{PenClientRecord, PendingEnvelope, PoboxReplayCache};
        use hogman_dag::{EntryHash, GroupId};
        use url::Url;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir =
            std::env::temp_dir().join(format!("hm-inbox-del-shout-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender_sk = Ed25519SecretKey::generate().unwrap();
        let sender_pk = sender_sk.public_key();
        let rec = PenClientRecord::new_active(
            gid,
            EntryHash::from_bytes([0x55; 32]),
            "dev-lab".to_owned(),
            "p.hogpen.network".to_owned(),
            sender_pk,
            sender_pk,
            sender_pk,
            1,
            1,
            1,
            1,
            EntryHash::from_bytes([0x55; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let env_store = PoboxEnvelopeStore::for_store(&store, gid);
        let msg_id = [0x99u8; 16];
        let now = unix_now_secs();
        env_store
            .record_and_store_batch_atomic(
                &[
                    PendingEnvelope {
                        lane: EnvelopeLane::Shout,
                        app: POBOX_APP_SHOUT.to_owned(),
                        sender_pk: *sender_pk.as_bytes(),
                        msg_id: [0x01; 16],
                        sent_at_unix: now - 10,
                        shout_seq: Some(1),
                        pinned: false,
                        payload: b"first shout".to_vec(),
                    },
                    PendingEnvelope {
                        lane: EnvelopeLane::Shout,
                        app: POBOX_APP_SHOUT.to_owned(),
                        sender_pk: *sender_pk.as_bytes(),
                        msg_id: [0x02; 16],
                        sent_at_unix: now - 5,
                        shout_seq: Some(2),
                        pinned: true,
                        payload: b"second pinned shout".to_vec(),
                    },
                    PendingEnvelope {
                        lane: EnvelopeLane::Direct,
                        app: "ci/v1".to_owned(),
                        sender_pk: *sender_pk.as_bytes(),
                        msg_id,
                        sent_at_unix: now - 2,
                        shout_seq: None,
                        pinned: false,
                        payload: br#"{"ok":true}"#.to_vec(),
                    },
                ],
                now,
                Some(2),
            )
            .unwrap();

        // Query shouts with `--since 1` returns only shout #2.
        let shouts = query_local_envelopes(
            &state_dir,
            &gid,
            "dev-lab",
            None,
            Some(EnvelopeLane::Shout),
            None,
            Some("1"),
            None,
        )
        .unwrap();
        assert_eq!(shouts.len(), 1);
        assert_eq!(shouts[0].shout_seq, Some(2));
        assert!(shouts[0].pinned);
        assert_eq!(shouts[0].text.as_deref(), Some("second pinned shout"));

        let ctx = CliContext {
            state_dir: state_dir.clone(),
            using_default_state_dir: false,
            json: true,
            verbose: false,
            allow_insecure_http: false,
            password_file: None,
            config: HogmanConfig::default(),
        };

        // Run `hogman inbox --shouts --json` (succeeds cleanly).
        run_inbox_shouts(&ctx, Some("dev-lab".to_owned()), None, Some("1".to_owned()))
            .await
            .unwrap();

        // Run `hogman inbox read --sender <64-hex> <msg_id> --out <file>` -> writes 0600 file!
        let out_file = state_dir.join("out.json");
        run_inbox_read(
            &ctx,
            Some("dev-lab".to_owned()),
            sender_pk.to_hex(),
            hex::encode(msg_id),
            Some(out_file.clone()),
            false,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&out_file).unwrap(), br#"{"ok":true}"#);

        // Run `hogman inbox delete --sender <64-hex> <msg_id>` -> zero-wipes + tombstones replay.json!
        run_inbox_delete(
            &ctx,
            Some("dev-lab".to_owned()),
            sender_pk.to_hex(),
            hex::encode(msg_id),
        )
        .await
        .unwrap();

        assert!(
            env_store
                .list_filtered(Some(EnvelopeLane::Direct), Some("ci/v1"), None, None)
                .unwrap()
                .is_empty()
        );
        let mut replay = PoboxReplayCache::load(&store, &gid).unwrap();
        assert!(
            !replay
                .check_and_record(*sender_pk.as_bytes(), msg_id, now - 2, now)
                .unwrap(),
            "deleted envelope must be tombstoned in replay.json so it can never resurrect"
        );

        // Deleting a second time fails closed (not found).
        assert!(
            run_inbox_delete(
                &ctx,
                Some("dev-lab".to_owned()),
                sender_pk.to_hex(),
                hex::encode(msg_id),
            )
            .await
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn inbox_watch_standalone_hydrates_pen_directory_for_newly_joined_member_dm_and_shout() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use axum::Router;
        use axum::body::{Body, Bytes};
        use axum::extract::{Path as AxumPath, Query};
        use axum::http::{HeaderValue, StatusCode, header};
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use ciborium::Value;
        use hogman_dag::cbor::{CborMapBuilder, cbor_u64, encode_canonical_value_int_keys};
        use hogman_dag::pobox::{
            AppEnvelope, MailBody, MailScope, POBOX_VERSION, SignedMailPayload, seal_direct_mail,
            seal_shout_mail,
        };
        use hogman_dag::{
            AddDeviceOp, AuthorityState, CanonicalCbor, Ed25519Signature, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
            SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg, compute_key_commit,
            encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
        };
        use serde::Deserialize;
        use tokio::net::TcpListener;
        use tokio::sync::{Notify, mpsc};
        use url::Url;

        use crate::config::HogmanConfig;
        use crate::ops;
        use crate::state::{PenClientRecord, open_hot_keychain};

        hogman_net::ensure_crypto_provider();
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let bob_dir =
            std::env::temp_dir().join(format!("hm-watch-standalone-dir-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&bob_dir).unwrap();

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_dev_sk = Ed25519SecretKey::generate().unwrap();
        let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
        let owner_dev_ek = owner_dev_kem.public_key().unwrap();

        // Bob's local keys persisted ONLY in Bob's HotKeychain (zero OwnerKeyVault).
        let bob_kc = open_hot_keychain(&bob_dir).unwrap();
        let bob_seed = ops::load_or_init_master_seed(&bob_kc).unwrap();
        let bob_sk = derive_pen_transport_key(&bob_seed, &group_id);
        let bob_pk = bob_sk.public_key();
        let bob_kem = HybridKemKeyPair::generate().unwrap();
        ops::store_device_hybrid_kem(&bob_kc, group_id, &bob_kem).unwrap();
        let bob_ek = bob_kem.public_key().unwrap();

        // Charlie will join mid-watch and immediately send a DM + Shout.
        let charlie_sk = Ed25519SecretKey::generate().unwrap();
        let charlie_pk = charlie_sk.public_key();
        let charlie_kem = HybridKemKeyPair::generate().unwrap();
        let charlie_ek = charlie_kem.public_key().unwrap();

        let gmk1 = Gmk::generate().unwrap();
        let mut dir_v1 = DirectorySnapshot {
            pen_name: "Watch Pen".to_owned(),
            pen_slug: "watchpen".to_owned(),
            ..Default::default()
        };
        dir_v1.members.insert(
            owner_dev_sk.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-box".to_owned(),
                member_id: None,
            },
        );
        dir_v1.members.insert(
            bob_pk,
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-laptop".to_owned(),
                member_id: None,
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: owner_dev_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_dev_ek.clone(),
                initial_device_pop: sign_device_pop(&owner_dev_sk, &group_id, &owner_dev_ek)
                    .unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &owner_dev_ek,
                    &group_id,
                    1,
                    1,
                    &owner_dev_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &dir_v1,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    ops::unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let mut st = AuthorityState::from_genesis(genesis.clone()).unwrap();
        let add_bob = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 2,
            prev_hash: st.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: bob_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: bob_ek.clone(),
                device_pop: sign_device_pop(&bob_sk, &group_id, &bob_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk1, &bob_ek, &group_id, 1, 1, &bob_pk).unwrap(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        st.apply_entry(add_bob.clone(), None).unwrap();
        let st_v1 = st.clone();

        // Prepare Charlie's AddDevice (seq 3), updated directory (dir_seq 2), DM, and Shout.
        let add_charlie = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 3,
            prev_hash: st.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: charlie_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: charlie_ek.clone(),
                device_pop: sign_device_pop(&charlie_sk, &group_id, &charlie_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk1, &charlie_ek, &group_id, 1, 1, &charlie_pk).unwrap(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        st.apply_entry(add_charlie.clone(), None).unwrap();
        let st_v2 = st;

        let mut dir_v2 = dir_v1.clone();
        dir_v2.members.insert(
            charlie_pk,
            MemberProfile {
                handle: "charlie".to_owned(),
                device_name: "charlie-laptop".to_owned(),
                member_id: None,
            },
        );
        let signed_dir_v1 =
            SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 1, &gmk1, &dir_v1)
                .unwrap()
                .to_canonical_cbor()
                .unwrap();
        let signed_dir_v2 =
            SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 2, &gmk1, &dir_v2)
                .unwrap()
                .to_canonical_cbor()
                .unwrap();

        let now_unix = ops::unix_now_secs();
        let mut dm_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0x61; 16],
            sent_at_unix: now_unix,
            sender_pubkey: charlie_pk,
            scope: MailScope::Direct {
                recipient_device_pubkey: bob_pk,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_DM, b"hello from charlie dm".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        dm_payload.sign(&charlie_sk).unwrap();
        let dm_cbor = seal_direct_mail(&bob_ek, &dm_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();

        let mut shout_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0x62; 16],
            sent_at_unix: now_unix,
            sender_pubkey: charlie_pk,
            scope: MailScope::Shout {
                gmk_epoch: 1,
                pinned: false,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"hello from charlie shout".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        shout_payload.sign(&charlie_sk).unwrap();
        let shout_cbor = seal_shout_mail(&gmk1, &shout_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();

        let encode_entries_json = move |st_ref: &AuthorityState,
                                        entries: &[hogman_dag::SignedLogEntry],
                                        since_seq: u64|
         -> Vec<u8> {
            let items: Vec<serde_json::Value> = entries
                .iter()
                .filter(|e| e.body.seq > since_seq)
                .map(|e| {
                    serde_json::json!({
                        "seq": e.body.seq,
                        "entry_hash": e.entry_hash().unwrap().to_hex(),
                        "owner_epoch": e.body.owner_epoch,
                        "is_spine": e.body.op.is_spine_op(),
                        "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
                    })
                })
                .collect();
            serde_json::to_vec(&serde_json::json!({
                "group_id": group_id.to_hex(),
                "head_seq": st_ref.head_seq(),
                "head_hash": st_ref.head_hash().to_hex(),
                "owner_epoch": st_ref.owner_epoch(),
                "recovery_epoch": st_ref.recovery_epoch(),
                "gmk_epoch": st_ref.gmk_epoch(),
                "frozen": st_ref.is_frozen(),
                "plan_tier": "free",
                "pinned_relay_url": "",
                "allowed_relay_urls": [],
                "entries": items,
                "has_more": false,
                "next_since_seq": st_ref.head_seq(),
            }))
            .unwrap()
        };

        struct MockRegistry {
            state: AuthorityState,
            entries: Vec<hogman_dag::SignedLogEntry>,
            directory_cbor: Option<Vec<u8>>,
            direct_envelopes: Vec<Vec<u8>>,
            shouts: Vec<(u64, Vec<u8>)>,
        }

        let mock = Arc::new(Mutex::new(MockRegistry {
            state: st_v1.clone(),
            entries: vec![genesis.clone(), add_bob.clone()],
            directory_cbor: Some(signed_dir_v1),
            direct_envelopes: Vec::new(),
            shouts: Vec::new(),
        }));

        let sse_connected = Arc::new(Notify::new());
        let (sse_tx, sse_rx) = mpsc::unbounded_channel::<String>();
        let sse_rx_slot = Arc::new(Mutex::new(Some(sse_rx)));

        #[derive(Deserialize)]
        struct EntriesQuery {
            since_seq: Option<u64>,
        }
        #[derive(Deserialize)]
        struct ShoutsQuery {
            after_seq: Option<u64>,
        }

        let m_entries = Arc::clone(&mock);
        let m_dir = Arc::clone(&mock);
        let m_direct_get = Arc::clone(&mock);
        let m_direct_ack = Arc::clone(&mock);
        let m_shouts = Arc::clone(&mock);
        let sse_connected_srv = Arc::clone(&sse_connected);
        let sse_rx_srv = Arc::clone(&sse_rx_slot);

        let app = Router::new()
            .route(
                "/v2/pens/{gid}/entries",
                get(
                    move |AxumPath(_gid): AxumPath<String>, Query(q): Query<EntriesQuery>| {
                        let st = Arc::clone(&m_entries);
                        async move {
                            let since = q.since_seq.unwrap_or(0);
                            let g = st.lock().unwrap();
                            let body = encode_entries_json(&g.state, &g.entries, since);
                            (
                                StatusCode::OK,
                                [(
                                    header::CONTENT_TYPE,
                                    HeaderValue::from_static("application/json"),
                                )],
                                body,
                            )
                                .into_response()
                        }
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/directory",
                get(move |AxumPath(_gid): AxumPath<String>| {
                    let st = Arc::clone(&m_dir);
                    async move {
                        let g = st.lock().unwrap();
                        match &g.directory_cbor {
                            Some(raw) => (
                                StatusCode::OK,
                                [(
                                    header::CONTENT_TYPE,
                                    HeaderValue::from_static("application/cbor"),
                                )],
                                Bytes::from(raw.clone()),
                            )
                                .into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/direct",
                get(move |AxumPath(_gid): AxumPath<String>| {
                    let st = Arc::clone(&m_direct_get);
                    async move {
                        let g = st.lock().unwrap();
                        let items: Vec<Value> = g
                            .direct_envelopes
                            .iter()
                            .cloned()
                            .map(Value::Bytes)
                            .collect();
                        let mut map = CborMapBuilder::new();
                        map.insert(1, Value::Array(items));
                        let bytes = encode_canonical_value_int_keys(&map.build()).unwrap();
                        (
                            StatusCode::OK,
                            [(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("application/cbor"),
                            )],
                            bytes,
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/direct/ack",
                post(move |AxumPath(_gid): AxumPath<String>| {
                    let st = Arc::clone(&m_direct_ack);
                    async move {
                        let mut g = st.lock().unwrap();
                        let cleared = g.direct_envelopes.len() as u64;
                        g.direct_envelopes.clear();
                        let mut map = CborMapBuilder::new();
                        map.insert(1, cbor_u64(cleared));
                        let bytes = encode_canonical_value_int_keys(&map.build()).unwrap();
                        (
                            StatusCode::OK,
                            [(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("application/cbor"),
                            )],
                            bytes,
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/v2/pens/{gid}/pobox/shouts",
                get(
                    move |AxumPath(_gid): AxumPath<String>, Query(q): Query<ShoutsQuery>| {
                        let st = Arc::clone(&m_shouts);
                        async move {
                            let after = q.after_seq.unwrap_or(0);
                            let g = st.lock().unwrap();
                            let rows: Vec<Value> = g
                                .shouts
                                .iter()
                                .filter(|(seq, _)| *seq > after)
                                .map(|(seq, raw)| {
                                    Value::Array(vec![cbor_u64(*seq), Value::Bytes(raw.clone())])
                                })
                                .collect();
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Array(rows));
                            let bytes = encode_canonical_value_int_keys(&map.build()).unwrap();
                            (
                                StatusCode::OK,
                                [(
                                    header::CONTENT_TYPE,
                                    HeaderValue::from_static("application/cbor"),
                                )],
                                bytes,
                            )
                                .into_response()
                        }
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/watch",
                get(move |AxumPath(_gid): AxumPath<String>| {
                    let connected = Arc::clone(&sse_connected_srv);
                    let rx_slot = Arc::clone(&sse_rx_srv);
                    async move {
                        let rx_opt = rx_slot.lock().unwrap().take();
                        connected.notify_one();
                        let stream = futures_util::stream::unfold(rx_opt, |mut opt| async move {
                            let rx = opt.as_mut()?;
                            let chunk = rx.recv().await?;
                            Some((Ok::<Bytes, std::io::Error>(Bytes::from(chunk)), opt))
                        });
                        (
                            StatusCode::OK,
                            [(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("text/event-stream"),
                            )],
                            Body::from_stream(stream),
                        )
                            .into_response()
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let reg_url = Url::parse(&format!("http://{addr}")).unwrap();

        // Seed Bob at head_seq=2, dir_seq=1 (only owner + bob; charlie NOT present yet).
        let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
        ops::store_pen_gmk(&bob_kc, group_id, &gmk1).unwrap();
        let mut bob_rec = PenClientRecord::new_active(
            group_id,
            st_v1.genesis_hash(),
            "watchpen".to_owned(),
            "pens.example".to_owned(),
            bob_pk,
            owner_sk.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            st_v1.head_seq(),
            st_v1.head_hash(),
            reg_url.clone(),
            Vec::new(),
            Some(dir_v1),
        );
        bob_rec.directory_seq = 1;
        bob_store.upsert_pen(bob_rec).unwrap();
        bob_store.save_pen_authority_log(&st_v1).unwrap();
        drop(bob_store);

        // Writer that forwards each completed NDJSON line to an async channel.
        struct ChannelLineWriter {
            buf: Vec<u8>,
            tx: mpsc::UnboundedSender<String>,
        }
        impl std::io::Write for ChannelLineWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.buf.extend_from_slice(data);
                while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                    let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
                    self.buf.drain(..=pos);
                    let _ = self.tx.send(line);
                }
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();
        let cancel = CancellationToken::new();
        let watch_cancel = cancel.clone();
        let watch_ctx = CliContext {
            state_dir: bob_dir.clone(),
            using_default_state_dir: false,
            json: true,
            verbose: false,
            allow_insecure_http: true,
            password_file: None,
            config: HogmanConfig::default(),
        };
        let watch_task = tokio::spawn(async move {
            let mut writer = ChannelLineWriter {
                buf: Vec::new(),
                tx: line_tx,
            };
            run_inbox_watch_to_writer(
                &watch_ctx,
                InboxWatchArgs {
                    pen: Some("watchpen".to_owned()),
                    app: None,
                    shouts_only: false,
                    from_start: false,
                    since: None,
                    standalone: true,
                },
                &mut writer,
                watch_cancel,
            )
            .await
        });

        // Wait until the standalone watcher connects to `/watch`.
        tokio::time::timeout(Duration::from_secs(30), sse_connected.notified())
            .await
            .expect("standalone watcher must connect to SSE /watch");

        // Now Charlie joins mid-watch (seq 3, dir_seq 2) and immediately sends a DM + Shout.
        {
            let mut g = mock.lock().unwrap();
            g.state = st_v2;
            g.entries.push(add_charlie);
            g.directory_cbor = Some(signed_dir_v2);
            g.direct_envelopes.push(dm_cbor);
            g.shouts.push((1, shout_cbor));
        }

        // Push ONLY pobox_direct + pobox_shout wakes (no separate directory_updated required!).
        let payload = serde_json::json!({ "group_id": group_id.to_hex() }).to_string();
        sse_tx
            .send(format!(
                "event: pobox_direct\ndata: {payload}\n\nevent: pobox_shout\ndata: {payload}\n\n"
            ))
            .unwrap();

        let mut received: Vec<serde_json::Value> = Vec::new();
        while received.len() < 2 {
            let line = tokio::time::timeout(Duration::from_secs(30), line_rx.recv())
                .await
                .expect("timed out waiting for standalone watch NDJSON output")
                .expect("watch output channel closed early");
            let parsed: serde_json::Value =
                serde_json::from_str(&line).expect("valid NDJSON line");
            received.push(parsed);
        }

        cancel.cancel();
        watch_task
            .await
            .expect("watch task joined cleanly")
            .expect("watch task exited Ok");

        let dm_ev = received
            .iter()
            .find(|v| v.get("app").and_then(|k| k.as_str()) == Some("dm"))
            .expect("expected emitted DM event from charlie");
        assert_eq!(
            dm_ev.get("text").and_then(|b| b.as_str()),
            Some("hello from charlie dm")
        );
        assert_eq!(
            dm_ev.get("sender_handle").and_then(|h| h.as_str()),
            Some("charlie"),
            "standalone watch must hydrate PenDirectory so newly joined member DM has sender_handle='charlie': {dm_ev}"
        );
        assert_eq!(
            dm_ev.get("sender_device_name").and_then(|d| d.as_str()),
            Some("charlie-laptop")
        );

        let shout_ev = received
            .iter()
            .find(|v| v.get("app").and_then(|k| k.as_str()) == Some("shout"))
            .expect("expected emitted shout event from charlie");
        assert_eq!(
            shout_ev.get("text").and_then(|b| b.as_str()),
            Some("hello from charlie shout")
        );
        assert_eq!(
            shout_ev.get("sender_handle").and_then(|h| h.as_str()),
            Some("charlie"),
            "standalone watch must hydrate PenDirectory so newly joined member shout has sender_handle='charlie': {shout_ev}"
        );
        assert_eq!(
            shout_ev.get("sender_device_name").and_then(|d| d.as_str()),
            Some("charlie-laptop")
        );

        // Verify hydrated PenDirectory was persisted in ClientStore on disk (`dir_seq == 2`).
        let persisted_store = ClientStore::open_readonly(bob_dir.clone()).unwrap();
        let persisted_rec = persisted_store.get_pen(&group_id).unwrap();
        assert_eq!(persisted_rec.directory_seq, 2);
        assert_eq!(
            persisted_rec
                .directory
                .as_ref()
                .and_then(|d| d.members.get(&charlie_pk))
                .map(|m| m.handle.as_str()),
            Some("charlie")
        );

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&bob_dir);
    }
}
