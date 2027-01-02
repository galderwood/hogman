//! CLI command handlers for `hogman msg` (including `--all` pen broadcasts) and `hogman inbox`.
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
use std::sync::Arc;

use anyhow::{Context, bail};
use hogman_dag::pobox::{
    MAX_DIRECT_ENVELOPE_BYTES, MAX_SHOUT_ENVELOPE_BYTES, POBOX_APP_DM, POBOX_APP_SHOUT,
    validate_app_namespace,
};
use hogman_dag::{DirectorySnapshot, Ed25519PublicKey, GroupId, derive_pen_transport_key};
use hogman_send::{
    PendingOfferSummary, ResumablePartialSummary, SEND_SIGNALING_APP, format_bytes_human,
    list_resumable_partials_readonly, load_pending_offers_readonly,
    resolve_default_receive_dir_path,
};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::config::resolve_effective_pen_arg;
use crate::daemon::{
    DaemonEvent, EventsConsumer, default_ipc_socket_path, subscribe_events_via_daemon_ipc,
};
use crate::ops::pobox::{
    EnvelopeView, RecipientTarget, SendDirectOutcome, SendShoutOutcome, load_or_hydrate_directory,
    lookup_local_envelope, parse_msg_id_hex, project_envelope_meta, query_local_envelopes,
    send_direct_envelope, send_shout_envelope,
};
use crate::ops::pobox_door::sweep_expired_doors;
use crate::ops::pobox_door::workflow::{PendingApprovalsSnapshot, inspect_pen_pending_approvals};
use crate::ops::{
    load_master_seed_readonly, load_or_unwrap_verified_pen_gmk, resolve_pen,
    sync_authority_state_from_registry, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, EnvelopeLane, OwnerUnlockCache, PenLifecycleStatus, PoboxEnvelopeStore,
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

fn warn_legacy_pobox_migration_to<W: std::io::Write>(
    env_store: &PoboxEnvelopeStore,
    now_unix: i64,
    warn_writer: &mut W,
) -> Vec<String> {
    let (_outcome, warnings) = env_store.migrate_legacy_v1_files_best_effort(now_unix);
    let sanitized: Vec<String> = warnings
        .into_iter()
        .map(|w| sanitize_cli_display(&w))
        .collect();
    for warning in &sanitized {
        let _ = writeln!(warn_writer, "Warning: {warning}");
    }
    sanitized
}

fn warn_legacy_pobox_migration_to_stderr(env_store: &PoboxEnvelopeStore, now_unix: i64) {
    let mut stderr = std::io::stderr();
    let _ = warn_legacy_pobox_migration_to(env_store, now_unix, &mut stderr);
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
    format!(
        "Posted shout #{} to '{}' (epoch {}).",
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
            let tag = match env.shout_seq {
                Some(seq) => format!("[shout #{seq}]"),
                None => "[shout]".to_owned(),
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
    pub all: bool,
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

/// Disambiguated `hogman msg` invocation mode (`DX-08`, `D-133`).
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
    BroadcastShout {
        app: Option<String>,
        text: String,
    },
}

/// Resolves the `hogman msg` positional + flag grammar fail-closed (`DX-08`, `D-133`):
/// - With `--all`: rejects `--peer`, `--stdin`, `--file`; requires strictly 1 positional `<text>`;
///   supports `--app`.
/// - With `--peer`: rejects `--all`; accepts 0 or 1 positional payload (2+ is an error);
///   `--stdin`, `--file`, and inline payload are mutually exclusive; `--app` defaults to `"dm"`.
/// - Without `--peer`/`--all`: `--app`, `--stdin`, and `--file` are rejected; positional 0
///   is `<recipient>` and positional 1 is `<text>` (sent with `app = "dm"`).
pub(crate) fn parse_msg_invocation(
    args: Vec<String>,
    peer: Option<String>,
    all: bool,
    app: Option<String>,
    stdin: bool,
    file: Option<PathBuf>,
) -> anyhow::Result<ParsedMsgInvocation> {
    if all {
        if peer.is_some() {
            bail!("--all cannot be combined with --peer");
        }
        if stdin || file.is_some() {
            bail!("--stdin and --file cannot be combined with --all");
        }
        let mut iter = args.into_iter();
        let Some(text) = iter.next() else {
            bail!("message text is required for `hogman msg --all <text>`");
        };
        if iter.next().is_some() {
            bail!("too many positional arguments for `hogman msg --all <text>`");
        }
        if let Some(ref ns) = app {
            validate_app_namespace(ns)?;
        }
        return Ok(ParsedMsgInvocation::BroadcastShout { app, text });
    }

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
        bail!("--app requires --peer <64-hex | @handle/device> or --all");
    }
    if stdin || file.is_some() {
        bail!("--stdin and --file require --peer");
    }

    let mut iter = args.into_iter();
    let Some(recipient) = iter.next() else {
        bail!(
            "usage: `hogman msg <recipient> <text>`, `hogman msg --all <text>`, or `hogman msg --peer <peer> [--app <ns>] (<payload> | --stdin | --file <path>)`"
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

/// CLI entrypoint for `hogman msg` (handle DM, `--all` broadcast shout, OR `--peer` / `--app` single-device envelope).
pub(super) async fn run_msg(ctx: &CliContext, cmd: MsgCommandArgs) -> anyhow::Result<()> {
    let reads_stdin = cmd.stdin;
    let parsed = parse_msg_invocation(cmd.args, cmd.peer, cmd.all, cmd.app, cmd.stdin, cmd.file)?;

    if let ParsedMsgInvocation::BroadcastShout { app, text } = parsed {
        return run_shout(ctx, cmd.pen, app, text).await;
    }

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
        ParsedMsgInvocation::BroadcastShout { .. } => unreachable!("handled above"),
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

/// CLI entrypoint for `hogman msg --all [--pen <pen>] [--app <ns>] <text>`.
pub(super) async fn run_shout(
    ctx: &CliContext,
    pen: Option<String>,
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
    let master_seed = load_master_seed_readonly(&keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;
    let (state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id).await?;
    let gmk =
        load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state).await?;

    let outcome = send_shout_envelope(
        &client,
        &sk_device,
        &state,
        &gmk,
        &app_ns,
        text.into_bytes(),
        false,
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

/// Parsed arguments passed from `Commands::Inbox` into [`run_inbox`].
#[derive(Debug, Clone, Default)]
pub(super) struct InboxCommandArgs {
    pub pen: Option<String>,
    pub app: Option<String>,
    pub filter_msg: bool,
    pub filter_file: bool,
    pub filter_request: bool,
    pub reset_clock_guard: bool,
}

/// Redacted, secret-free JSON view of pending incoming/resumable file transfers in `hogman inbox`.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct InboxFilesView {
    pub offers: Vec<PendingOfferSummary>,
    pub partials: Vec<ResumablePartialSummary>,
}

/// Redacted, secret-free JSON view of a pending join door drop in `hogman inbox`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxJoinRequestView {
    pub kind: &'static str,
    pub door_id: String,
    pub knock_id: String,
    pub handle: String,
    pub device_name: String,
    pub fingerprint: String,
    pub sas: String,
    pub wants_host: bool,
    pub needs_backfill_only: bool,
    pub is_owner_handle_collision: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_restore_member_id: Option<String>,
}

/// Redacted, secret-free JSON view of a pending own-device door drop in `hogman inbox`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxOwnDeviceRequestView {
    pub kind: &'static str,
    pub door_id: String,
    pub knock_id: String,
    pub handle: String,
    pub device_name: String,
    pub fingerprint: String,
    pub sas: String,
    pub needs_backfill_only: bool,
}

/// Redacted, secret-free JSON view of a pending owner-lane forwarded device-add request.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxOwnerRequestView {
    pub kind: &'static str,
    pub msg_id: String,
    pub requester_handle: String,
    pub requester_device_name: String,
    pub device_name: String,
    pub fingerprint: String,
}

/// Redacted, secret-free JSON view of all pending requests in `hogman inbox` (zero door keys/secrets).
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct InboxRequestsView {
    pub vault_locked: bool,
    pub join_requests: Vec<InboxJoinRequestView>,
    pub own_device_requests: Vec<InboxOwnDeviceRequestView>,
    pub owner_requests: Vec<InboxOwnerRequestView>,
}

impl InboxRequestsView {
    pub(crate) fn from_snapshot(snap: &PendingApprovalsSnapshot) -> Self {
        let join_requests = snap
            .join_drops
            .iter()
            .map(|j| InboxJoinRequestView {
                kind: "join_pen",
                door_id: j.door_id_hex.clone(),
                knock_id: j.knock_id.clone(),
                handle: crate::tui::sanitize_single_line(&j.drop.knock.handle),
                device_name: crate::tui::sanitize_single_line(&j.drop.knock.device_name),
                fingerprint: j.drop.fingerprint.clone(),
                sas: j.drop.sas.clone(),
                wants_host: j.drop.knock.wants_host,
                needs_backfill_only: j.needs_backfill_only,
                is_owner_handle_collision: j.is_owner_handle_collision,
                pending_restore_member_id: j.pending_restore_member_id.clone(),
            })
            .collect();
        let own_device_requests = snap
            .add_own_drops
            .iter()
            .map(|o| InboxOwnDeviceRequestView {
                kind: "add_own_device",
                door_id: o.door_id_hex.clone(),
                knock_id: o.knock_id.clone(),
                handle: crate::tui::sanitize_single_line(&o.handle),
                device_name: crate::tui::sanitize_single_line(&o.drop.knock.device_name),
                fingerprint: o.drop.fingerprint.clone(),
                sas: o.drop.sas.clone(),
                needs_backfill_only: o.needs_backfill_only,
            })
            .collect();
        let owner_requests = snap
            .owner_requests
            .iter()
            .map(|r| InboxOwnerRequestView {
                kind: "owner_device_add",
                msg_id: hex::encode(r.msg_id),
                requester_handle: crate::tui::sanitize_single_line(&r.authoritative_handle),
                requester_device_name: crate::tui::sanitize_single_line(&r.requester_device_name),
                device_name: crate::tui::sanitize_single_line(&r.knock.device_name),
                fingerprint: r.fingerprint.clone(),
            })
            .collect();
        Self {
            vault_locked: snap.vault_locked,
            join_requests,
            own_device_requests,
            owner_requests,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        !self.vault_locked
            && self.join_requests.is_empty()
            && self.own_device_requests.is_empty()
            && self.owner_requests.is_empty()
    }
}

/// Unified strictly read-only inbox payload combining messages, file offers/partials, and pending
/// approval requests (`D-133`).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct UnifiedInboxReport {
    pub pen: String,
    pub messages: Vec<EnvelopeView>,
    pub files: InboxFilesView,
    pub requests: InboxRequestsView,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn format_inbox_offer_sender_single_line(o: &PendingOfferSummary) -> String {
    match (&o.sender_handle, &o.sender_device_name) {
        (Some(h), Some(d)) => format!(
            "@{}/{} [{}]",
            crate::tui::sanitize_single_line(h),
            crate::tui::sanitize_single_line(d),
            crate::tui::sanitize_single_line(&o.sender_fingerprint),
        ),
        (Some(h), None) => format!(
            "@{} [{}]",
            crate::tui::sanitize_single_line(h),
            crate::tui::sanitize_single_line(&o.sender_fingerprint),
        ),
        _ => format!("[{}]", crate::tui::sanitize_single_line(&o.sender_fingerprint)),
    }
}

/// Renders unified read-only `hogman inbox` output with every peer-controlled string sanitized
/// exclusively through [`crate::tui::sanitize_single_line`].
pub(crate) fn format_unified_inbox_display(
    report: &UnifiedInboxReport,
    dir: Option<&DirectorySnapshot>,
    show_msg: bool,
    show_file: bool,
    show_request: bool,
) -> String {
    let safe_pen = crate::tui::sanitize_single_line(&report.pen);

    let mut msg_lines: Vec<String> = Vec::new();
    let mut app_lines: Vec<String> = Vec::new();
    if show_msg {
        for env in &report.messages {
            // `hogman.send` signaling blobs are rendered cleanly under the Files section.
            if env.app == SEND_SIGNALING_APP && env.lane == EnvelopeLane::Direct {
                continue;
            }
            let sender = env
                .sender_handle
                .as_deref()
                .map(|h| format!("@{}", crate::tui::sanitize_single_line(h)))
                .unwrap_or_else(|| {
                    crate::tui::sanitize_single_line(&resolve_sender_label(&env.sender_peer_id, dir))
                });
            let when = style::format_unix_brief(env.sent_at_unix);
            if env.app == POBOX_APP_DM && env.lane == EnvelopeLane::Direct {
                let safe_body = match env.text.as_deref() {
                    Some(t) => crate::tui::sanitize_single_line(t),
                    None => format!("<binary {} bytes>", env.byte_len),
                };
                msg_lines.push(format!("  [dm] {sender} ({when}): {safe_body}"));
            } else if env.app == POBOX_APP_SHOUT && env.lane == EnvelopeLane::Shout {
                let tag = match env.shout_seq {
                    Some(seq) => format!("[shout #{seq}]"),
                    None => "[shout]".to_owned(),
                };
                let safe_body = match env.text.as_deref() {
                    Some(t) => crate::tui::sanitize_single_line(t),
                    None => format!("<binary {} bytes>", env.byte_len),
                };
                msg_lines.push(format!("  {tag} {sender} ({when}): {safe_body}"));
            } else {
                let safe_app = crate::tui::sanitize_single_line(&env.app);
                let safe_id = crate::tui::sanitize_single_line(&env.msg_id);
                let safe_sender_pk = crate::tui::sanitize_single_line(&env.sender_peer_id);
                app_lines.push(format!(
                    "  [{safe_app} {safe_id} — {} bytes from {sender} ({when})]\n    hogman inbox read --sender {safe_sender_pk} {safe_id}",
                    env.byte_len
                ));
            }
        }
    }

    let mut file_lines: Vec<String> = Vec::new();
    if show_file {
        for offer in &report.files.offers {
            let short_id: String = offer.transfer_id.chars().take(8).collect();
            let from = format_inbox_offer_sender_single_line(offer);
            file_lines.push(format!(
                "  [file {short_id}] from {from}: {} ({}, {} file(s), {}) — expires in {}s",
                crate::tui::sanitize_single_line(&offer.root_name),
                crate::tui::sanitize_single_line(&offer.kind),
                offer.file_count,
                format_bytes_human(offer.total_bytes),
                offer.remaining_ttl_secs,
            ));
        }
        for partial in &report.files.partials {
            let short_key: String = partial.resume_key.chars().take(8).collect();
            let rem_hours = partial.remaining_expiry_secs / 3600;
            let rem_mins = (partial.remaining_expiry_secs % 3600) / 60;
            file_lines.push(format!(
                "  [paused {short_key}] {} ({}) — verified {}/{} in {} (expires in {}h{:02}m)",
                crate::tui::sanitize_single_line(&partial.root_name),
                crate::tui::sanitize_single_line(&partial.kind),
                format_bytes_human(partial.verified_bytes),
                format_bytes_human(partial.total_bytes),
                crate::tui::sanitize_single_line(&partial.dest_dir.display().to_string()),
                rem_hours,
                rem_mins,
            ));
        }
    }

    let mut req_lines: Vec<String> = Vec::new();
    if show_request {
        if report.requests.vault_locked {
            req_lines.push(format!(
                "  Owner vault is locked; run `hogman inbox approve --pen {safe_pen}` to unlock and review owner requests."
            ));
        }
        for j in &report.requests.join_requests {
            let role = if j.is_owner_handle_collision {
                "client-only (owner-handle collision)"
            } else if j.wants_host {
                "desktop"
            } else {
                "client-only"
            };
            let suffix = if j.needs_backfill_only {
                " [backfill]"
            } else {
                ""
            };
            req_lines.push(format!(
                "  [join] @{} ({}) [{}] {role}{suffix} — verify code: {}",
                j.handle, j.device_name, j.fingerprint, j.sas
            ));
        }
        for o in &report.requests.own_device_requests {
            let suffix = if o.needs_backfill_only {
                " [backfill]"
            } else {
                ""
            };
            req_lines.push(format!(
                "  [own-device] @{} ({}) [{}]{suffix} — verify code: {}",
                o.handle, o.device_name, o.fingerprint, o.sas
            ));
        }
        for r in &report.requests.owner_requests {
            req_lines.push(format!(
                "  [device-add] @{}/{} requested new device {} [{}]",
                r.requester_handle, r.requester_device_name, r.device_name, r.fingerprint
            ));
        }
    }

    if msg_lines.is_empty() && app_lines.is_empty() && file_lines.is_empty() && req_lines.is_empty()
    {
        return format!("Inbox — {safe_pen} (empty)");
    }

    let mut sections: Vec<String> = Vec::new();
    sections.push(format!("Inbox — {safe_pen}"));

    if !msg_lines.is_empty() {
        let mut block = String::from("Messages:");
        for line in msg_lines {
            block.push('\n');
            block.push_str(&line);
        }
        sections.push(block);
    }

    if !file_lines.is_empty() {
        let mut block = String::from("Files:");
        for line in file_lines {
            block.push('\n');
            block.push_str(&line);
        }
        block.push_str(&format!(
            "\n  Receive: hogman inbox receive --pen {safe_pen}"
        ));
        sections.push(block);
    }

    if !req_lines.is_empty() {
        let mut block = String::from("Requests:");
        for line in req_lines {
            block.push('\n');
            block.push_str(&line);
        }
        block.push_str(&format!(
            "\n  Approve: hogman inbox approve --pen {safe_pen}"
        ));
        sections.push(block);
    }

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

/// Core testable strictly read-only, non-blocking collector for bare `hogman inbox` and
/// `--msg` / `--file` / `--request`.
///
/// Guarantees:
/// - NEVER unlocks `HGO1` (always passes a fresh empty [`OwnerUnlockCache`]).
/// - NEVER deletes `hogman.send` blobs, writes replay tombstones, or mutates staging directories.
/// - NEVER prompts interactively.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn collect_unified_inbox_readonly(
    ctx: &CliContext,
    pen: Option<&str>,
    show_msg: bool,
    show_file: bool,
    show_request: bool,
    receive_scan_dir: Option<&Path>,
    now_unix: i64,
) -> anyhow::Result<(UnifiedInboxReport, Option<DirectorySnapshot>)> {
    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen, true)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();

    let mut warnings: Vec<String> = Vec::new();

    let messages = if show_msg {
        query_local_envelopes(
            &ctx.state_dir,
            &rec.group_id,
            &rec.pen_slug,
            rec.directory.as_ref(),
            None,
            None,
            None,
            None,
        )?
    } else {
        Vec::new()
    };

    let files = if show_file {
        let offer_records =
            load_pending_offers_readonly(&ctx.state_dir, Some(&rec.group_id), now_unix)?;
        let offers = offer_records.iter().map(|r| r.to_summary(now_unix)).collect();
        let partials = list_resumable_partials_readonly(
            &ctx.state_dir,
            Some(&rec.group_id.to_hex()),
            receive_scan_dir,
            now_unix,
        );
        InboxFilesView { offers, partials }
    } else {
        InboxFilesView::default()
    };

    let requests = if show_request {
        let unlock_cache = Arc::new(OwnerUnlockCache::new());
        match inspect_pen_pending_approvals(
            &ctx.state_dir,
            ctx.allow_insecure_http,
            &rec.pen_slug,
            false,
            &unlock_cache,
        )
        .await
        {
            Ok(snap) => InboxRequestsView::from_snapshot(&snap),
            Err(err) => {
                warnings.push(format!(
                    "could not check pending requests: {}",
                    crate::tui::sanitize_single_line(&err.to_string())
                ));
                InboxRequestsView::default()
            }
        }
    } else {
        InboxRequestsView::default()
    };

    let report = UnifiedInboxReport {
        pen: rec.pen_slug,
        messages,
        files,
        requests,
        warnings,
    };
    Ok((report, rec.directory))
}

/// CLI entrypoint for `hogman inbox [--pen <pen>] [--msg] [--file] [--request]` (plus `--app <ns>`
/// backwards-compatible app-filtered listing and hidden `--reset-clock-guard`).
pub(super) async fn run_inbox(ctx: &CliContext, cmd: InboxCommandArgs) -> anyhow::Result<()> {
    if let Some(ref app) = cmd.app {
        validate_app_namespace(app)?;
    }

    if !cmd.reset_clock_guard && cmd.app.is_none() {
        let any_filter = cmd.filter_msg || cmd.filter_file || cmd.filter_request;
        let show_msg = !any_filter || cmd.filter_msg;
        let show_file = !any_filter || cmd.filter_file;
        let show_request = !any_filter || cmd.filter_request;
        let scan_dir = resolve_default_receive_dir_path()
            .ok()
            .filter(|p| p.is_dir());
        let (report, dir) = collect_unified_inbox_readonly(
            ctx,
            cmd.pen.as_deref(),
            show_msg,
            show_file,
            show_request,
            scan_dir.as_deref(),
            unix_now_secs(),
        )
        .await?;
        if ctx.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            for warning in &report.warnings {
                eprintln!("Warning: {warning}");
            }
            println!(
                "{}",
                format_unified_inbox_display(&report, dir.as_ref(), show_msg, show_file, show_request)
            );
        }
        return Ok(());
    }

    let app_filter = cmd.app;
    let pen = cmd.pen;
    let reset_clock_guard = cmd.reset_clock_guard;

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

    let inbox_out = crate::ops::sync_pen_inbox_envelopes(
        &mut store,
        &keychain,
        &rec,
        &client,
        &sk_device,
        state,
        now_unix,
    )
    .await;
    state = inbox_out.state;
    let mut sync_warnings: Vec<String> = inbox_out
        .warnings
        .into_iter()
        .map(|w| sanitize_cli_display(&w))
        .collect();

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

    let env_store = PoboxEnvelopeStore::new(&ctx.state_dir, rec.group_id);
    let (_mig_outcome, mig_warnings) = env_store.migrate_legacy_v1_files_best_effort(now_unix);
    for warning in mig_warnings {
        let safe = sanitize_cli_display(&warning);
        if ctx.json {
            eprintln!("Warning: {safe}");
        }
        sync_warnings.push(safe);
    }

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
            writeln!(writer, "[shout] {sender}: {}", sanitize_cli_display(text))?;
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

/// Core testable runner for `hogman inbox --watch [--shouts] [--json] [--app <ns>] [--from-start | --since <cursor>]`.
///
/// Strictly daemon-only via `<state_dir>/ipc.sock` `events` op — NEVER acquires `daemon.lock`!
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
            "hogman daemon is not running; start it with 'hogman daemon' (IPC '{}' unavailable: {err})",
            sanitize_cli_display(&ipc_sock.display().to_string())
        )
    })?;

    let env_store = PoboxEnvelopeStore::new(&ctx.state_dir, rec.group_id);
    warn_legacy_pobox_migration_to_stderr(&env_store, unix_now_secs());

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

    let env_store = PoboxEnvelopeStore::new(&ctx.state_dir, rec.group_id);
    warn_legacy_pobox_migration_to_stderr(&env_store, unix_now_secs());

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
            let tag = match s.shout_seq {
                Some(seq) => format!("[shout #{seq}]"),
                None => "[shout]".to_owned(),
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
                "no local pen state found for '{}' to resolve '{}'; run `hogman status --sync` first or pass a 64-hex device ID",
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
    let now_unix_i64 = unix_now_secs();
    warn_legacy_pobox_migration_to_stderr(&env_store, now_unix_i64);
    let _ = env_store.sweep_expired(now_unix_i64.max(0) as u64)?;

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
    warn_legacy_pobox_migration_to_stderr(&env_store, unix_now_secs());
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
                let parsed = parse_msg_invocation(
                    m.args, m.peer, m.all, m.app, m.stdin, m.file,
                )
                .unwrap();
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
                let parsed = parse_msg_invocation(
                    m.args, m.peer, m.all, m.app, m.stdin, m.file,
                )
                .unwrap();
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

        // 2b. `hogman msg --all [--app <ns>] <text>` parses cleanly (`D-133`, `T-64`)!
        let shout_cli =
            Cli::try_parse_from(["hogman", "msg", "--all", "--app", "ci/v1", "deploy"])
                .unwrap();
        match shout_cli.command {
            Commands::Msg(m) => {
                let parsed = parse_msg_invocation(
                    m.args, m.peer, m.all, m.app, m.stdin, m.file,
                )
                .unwrap();
                assert_eq!(
                    parsed,
                    ParsedMsgInvocation::BroadcastShout {
                        text: "deploy".to_owned(),
                        app: Some("ci/v1".to_owned()),
                    }
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(Cli::try_parse_from(["hogman", "msg", "--all", "--peer", "@a/b", "hi"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "msg", "--all", "--stdin"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "msg", "--all", "--file", "/tmp/a"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "msg", "--all", "--pin", "hi"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "msg", "--pin", "@alice", "hi"]).is_err());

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
                false,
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
                false,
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
                false,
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
    fn t64_msg_pin_removed_from_cli_help_and_display_while_legacy_pinned_shouts_decode() {
        use crate::cli::Cli;
        use crate::state::PendingEnvelope;
        use clap::{CommandFactory, Parser};
        use hogman_dag::pobox::{
            AppEnvelope, MailBody, MailScope, POBOX_VERSION, SignedMailPayload, open_shout_mail,
            seal_shout_mail,
        };
        use hogman_dag::{CanonicalCbor, Ed25519Signature, Gmk, GroupId};

        // 1. `--pin` is rejected by `hogman msg` parser and absent from `hogman msg --help`.
        assert!(
            Cli::try_parse_from(["hogman", "msg", "--all", "--pin", "hi"]).is_err(),
            "`hogman msg --all --pin` MUST be rejected after T-64"
        );
        let cmd = Cli::command();
        let msg_sub = cmd
            .find_subcommand("msg")
            .expect("`msg` subcommand must exist");
        let help_text = msg_sub.clone().render_long_help().to_string();
        assert!(
            !help_text.contains("--pin"),
            "`hogman msg --help` must not advertise `--pin`:\n{help_text}"
        );

        // 2. Wire-level legacy `v0.2.18` `pinned: true` shout payloads still decode cleanly.
        let group_id = GroupId::generate().unwrap();
        let gmk = Gmk::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let now = unix_now_secs();
        let msg_id = [0x42u8; 16];
        let mut legacy_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id,
            sent_at_unix: now - 30,
            sender_pubkey: sk_owner.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: 1,
                pinned: true,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"legacy pinned notice".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        legacy_payload.sign(&sk_owner).unwrap();
        let wire_env = seal_shout_mail(&gmk, &legacy_payload).unwrap();
        let wire_cbor = wire_env.to_canonical_cbor().unwrap();
        let decoded_env = hogman_dag::pobox::ShoutEnvelope::from_canonical_cbor(&wire_cbor)
            .expect("legacy pinned ShoutEnvelope CBOR must still decode");
        assert!(decoded_env.pinned);
        let opened = open_shout_mail(&gmk, &group_id, 1, &decoded_env, now)
            .expect("legacy pinned shout must still open cleanly");
        assert_eq!(
            opened.scope,
            MailScope::Shout {
                gmk_epoch: 1,
                pinned: true,
            }
        );

        // 3. Stored `pinned: true` shout in `PoboxEnvelopeStore` decodes cleanly, preserves
        //    `EnvelopeView` JSON schema, and renders without `[pinned]`/`[PIN]` CLI badges.
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir =
            std::env::temp_dir().join(format!("hm-t64-legacy-pin-{}", hex::encode(rnd)));
        let env_store = PoboxEnvelopeStore::new(&state_dir, group_id);
        env_store
            .record_and_store_batch_atomic(
                &[PendingEnvelope {
                    lane: EnvelopeLane::Shout,
                    app: POBOX_APP_SHOUT.to_owned(),
                    sender_pk: *sk_owner.public_key().as_bytes(),
                    msg_id,
                    sent_at_unix: now - 30,
                    shout_seq: Some(9),
                    pinned: true,
                    payload: b"legacy pinned notice".to_vec(),
                }],
                now,
                Some(9),
            )
            .unwrap();
        let views = query_local_envelopes(
            &state_dir,
            &group_id,
            "myfarm",
            None,
            Some(EnvelopeLane::Shout),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(views.len(), 1);
        assert!(views[0].pinned, "EnvelopeView JSON schema remains backwards-compatible");
        assert_eq!(views[0].text.as_deref(), Some("legacy pinned notice"));

        let inbox_rendered = format_inbox_display("myfarm", &views, None);
        assert!(inbox_rendered.contains("[shout #9]"));
        assert!(inbox_rendered.contains("legacy pinned notice"));
        assert!(!inbox_rendered.contains("[pinned"));
        assert!(!inbox_rendered.contains("[PIN"));

        let unified_report = UnifiedInboxReport {
            pen: "myfarm".to_owned(),
            messages: views.clone(),
            files: InboxFilesView::default(),
            requests: InboxRequestsView::default(),
            warnings: vec![],
        };
        let unified_rendered =
            format_unified_inbox_display(&unified_report, None, true, false, false);
        assert!(unified_rendered.contains("[shout #9]"));
        assert!(!unified_rendered.contains("[pinned"));
        assert!(!unified_rendered.contains("[PIN"));

        let mut watch_buf = Vec::new();
        write_watch_item(&mut watch_buf, &views[0], false).unwrap();
        let watch_rendered = String::from_utf8(watch_buf).unwrap();
        assert!(watch_rendered.starts_with("[shout] "));
        assert!(!watch_rendered.contains("[pinned]"));

        let summary = format_send_shout_summary(
            "myfarm",
            &SendShoutOutcome {
                msg_id,
                gmk_epoch: 1,
                pinned: false,
                seq: 10,
            },
        );
        assert_eq!(summary, "Posted shout #10 to 'myfarm' (epoch 1).");

        let _ = std::fs::remove_dir_all(&state_dir);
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
        assert!(Cli::try_parse_from(["hogman", "inbox", "--file", "--watch"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "inbox", "--request", "--shouts"]).is_err());
        assert!(Cli::try_parse_from(["hogman", "inbox", "--msg", "--app", "ci/v1"]).is_err());

        // `inbox receive` and `inbox approve --code` parse cleanly (`D-133`):
        let recv = Cli::try_parse_from(["hogman", "inbox", "receive", "deadbeef", "--dir", "/tmp"])
            .expect("parse `hogman inbox receive`");
        match recv.command {
            Commands::Inbox(a) => match a.action {
                Some(InboxCommand::Receive(r)) => {
                    assert_eq!(r.transfer_id.as_deref(), Some("deadbeef"));
                    assert_eq!(r.dir.as_deref(), Some(Path::new("/tmp")));
                }
                other => panic!("unexpected: {other:?}"),
            },
            other => panic!("unexpected: {other:?}"),
        }

        let appr = Cli::try_parse_from([
            "hogman",
            "inbox",
            "approve",
            "--pen",
            "dev-lab",
            "--code",
            "123-456",
        ])
        .expect("parse `hogman inbox approve --code`");
        match appr.command {
            Commands::Inbox(a) => match a.action {
                Some(InboxCommand::Approve { pen, code, .. }) => {
                    assert_eq!(pen.as_deref(), Some("dev-lab"));
                    assert_eq!(code.as_deref(), Some("123-456"));
                }
                other => panic!("unexpected: {other:?}"),
            },
            other => panic!("unexpected: {other:?}"),
        }
        assert!(
            Cli::try_parse_from([
                "hogman",
                "inbox",
                "approve",
                "--pen",
                "dev-lab",
                "--code",
                "123-456",
                "--client-only",
            ])
            .is_err(),
            "`hogman inbox approve --client-only` must be rejected by clap (D-136)"
        );
    }

    #[tokio::test]
    async fn unified_inbox_readonly_aggregates_msgs_files_and_requests_without_mutating_or_unlocking()
    {
        use crate::config::HogmanConfig;
        use hogman_test_support::pobox_door_mock::{MockState, spawn_mock_registry};
        use crate::ops::pobox_door::{open_pobox_door, submit_pobox_knock};
        use crate::ops::{
            load_or_init_master_seed, store_device_hybrid_kem, store_owner_kem_keypair,
            store_owner_secret_key, store_pen_gmk,
        };
        use crate::registry_client::RegistryClient;
        use crate::state::{
            PenClientRecord, PendingEnvelope, open_hot_keychain, open_owner_vault,
        };
        use hogman_dag::test_support::{DagFixture, TempStateDir};
        use hogman_dag::{MemberProfile, derive_pen_transport_key};
        use hogman_send::signaling::{SEND_SIGNALING_APP, SendSignalMessage};

        let tmp = TempStateDir::new("unified-inbox-ro");
        let owner_dir = tmp.child("owner");
        let joiner_dir = tmp.child("joiner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        std::fs::create_dir_all(&joiner_dir).unwrap();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&owner_dir).unwrap();
        let vault = open_owner_vault(&owner_dir).unwrap();
        let seed = load_or_init_master_seed(&hot).unwrap();

        let mut dag = DagFixture::new_pen_with_builder(
            "inboxpen",
            true,
            true,
            |gid| derive_pen_transport_key(&seed, gid),
            |dir, _, _, dev_pk| {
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
        let alice = dag.add_device(false);
        dag.directory.members.insert(
            alice.pk,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-\x1b[31mlap".to_owned(),
                member_id: None,
            },
        );
        let gid = dag.group_id;
        store_owner_secret_key(&vault, gid, &dag.owner_sk).unwrap();
        store_owner_kem_keypair(&vault, gid, dag.owner_kem.as_ref().unwrap()).unwrap();
        store_device_hybrid_kem(&hot, gid, &dag.initial_device_kem).unwrap();
        store_pen_gmk(&hot, gid, &dag.gmk).unwrap();

        let mock_state = std::sync::Arc::new(std::sync::Mutex::new(MockState {
            entries: vec![(1, dag.genesis_entry().clone()), (2, alice.entry.clone())],
            ..Default::default()
        }));
        let (reg_url, mock_task) = spawn_mock_registry(std::sync::Arc::clone(&mock_state)).await;
        let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();

        let rec = PenClientRecord::new_active(
            gid,
            dag.genesis_hash(),
            "inboxpen".to_owned(),
            "p.hogpen.network".to_owned(),
            dag.initial_device_pk,
            dag.owner_pk,
            dag.rec_bundle.pk_recovery,
            1,
            1,
            1,
            dag.state.head_seq(),
            dag.state.head_hash(),
            reg_url.clone(),
            vec![],
            Some(dag.directory.clone()),
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&dag.state).unwrap();

        // Open a JoinPen door and have a joiner knock with ANSI/BiDi in device_name.
        let opened = open_pobox_door(
            &mut store,
            &hot,
            &vault,
            "inboxpen",
            3600,
            Some(1),
            false,
            true,
        )
        .await
        .expect("open door");

        let mut j_store = ClientStore::open(joiner_dir.clone()).unwrap();
        let j_hot = open_hot_keychain(&joiner_dir).unwrap();
        let submitted = submit_pobox_knock(
            &mut j_store,
            &j_hot,
            &reg_client,
            opened.door_key.as_str(),
            "bob",
            "bob-laptop",
            false,
            true,
        )
        .await
        .expect("submit knock");

        // Seed 1 DM (with ANSI payload), 1 shout, 1 LIVE file offer, and 1 EXPIRED file offer in PoboxEnvelopeStore.
        let now = unix_now_secs();
        let live_offer = SendSignalMessage::Offer {
            v: 1,
            transfer_id: hex::encode([0x11u8; 16]),
            kind: "file".to_owned(),
            root_name: "report.pdf".to_owned(),
            file_count: 1,
            empty_dir_count: 0,
            total_bytes: 2048,
            chunk_size: hogman_send::SEND_CHUNK_BYTES as u32,
            manifest_bytes: 128,
            manifest_blake3: hex::encode([0x55u8; 32]),
            stream_token: hex::encode([0x22u8; 32]),
            expires_at_unix: now + 600,
        };
        let expired_offer = SendSignalMessage::Offer {
            v: 1,
            transfer_id: hex::encode([0x33u8; 16]),
            kind: "file".to_owned(),
            root_name: "stale.bin".to_owned(),
            file_count: 1,
            empty_dir_count: 0,
            total_bytes: 512,
            chunk_size: hogman_send::SEND_CHUNK_BYTES as u32,
            manifest_bytes: 128,
            manifest_blake3: hex::encode([0x66u8; 32]),
            stream_token: hex::encode([0x44u8; 32]),
            expires_at_unix: now - 120,
        };
        let env_store = PoboxEnvelopeStore::for_store(&store, gid);
        env_store
            .record_and_store_batch_atomic(
                &[
                    PendingEnvelope {
                        lane: EnvelopeLane::Direct,
                        app: POBOX_APP_DM.to_owned(),
                        sender_pk: *alice.pk.as_bytes(),
                        msg_id: [0x01; 16],
                        sent_at_unix: now - 30,
                        shout_seq: None,
                        pinned: false,
                        payload: b"hello \x1b[31mworld".to_vec(),
                    },
                    PendingEnvelope {
                        lane: EnvelopeLane::Shout,
                        app: POBOX_APP_SHOUT.to_owned(),
                        sender_pk: *alice.pk.as_bytes(),
                        msg_id: [0x02; 16],
                        sent_at_unix: now - 20,
                        shout_seq: Some(1),
                        pinned: false,
                        payload: b"team update".to_vec(),
                    },
                    PendingEnvelope {
                        lane: EnvelopeLane::Direct,
                        app: SEND_SIGNALING_APP.to_owned(),
                        sender_pk: *alice.pk.as_bytes(),
                        msg_id: [0x03; 16],
                        sent_at_unix: now - 10,
                        shout_seq: None,
                        pinned: false,
                        payload: serde_json::to_vec(&live_offer).unwrap(),
                    },
                    PendingEnvelope {
                        lane: EnvelopeLane::Direct,
                        app: SEND_SIGNALING_APP.to_owned(),
                        sender_pk: *alice.pk.as_bytes(),
                        msg_id: [0x04; 16],
                        sent_at_unix: now - 180,
                        shout_seq: None,
                        pinned: false,
                        payload: serde_json::to_vec(&expired_offer).unwrap(),
                    },
                ],
                now,
                Some(1),
            )
            .unwrap();
        let replay_path = owner_dir.join("pobox").join(gid.to_hex()).join("replay.json");
        let replay_before = std::fs::read(&replay_path).ok();
        let send_envs_before = env_store
            .list_filtered(Some(EnvelopeLane::Direct), Some(SEND_SIGNALING_APP), None, None)
            .unwrap()
            .len();
        assert_eq!(send_envs_before, 2);

        let ctx = CliContext {
            state_dir: owner_dir.clone(),
            using_default_state_dir: false,
            json: false,
            verbose: false,
            allow_insecure_http: true,
            password_file: None,
            config: HogmanConfig::default(),
        };

        // 1. Bare unified read-only inbox (unsealed vault) collects messages + files + pending
        //    door requests WITHOUT deleting the expired file offer blob or touching replay.json!
        let (report, dir) = collect_unified_inbox_readonly(
            &ctx,
            Some("inboxpen"),
            true,
            true,
            true,
            None,
            now,
        )
        .await
        .expect("read-only unified inbox must succeed");

        assert!(
            report.warnings.is_empty(),
            "unexpected inbox warnings: {:?}",
            report.warnings
        );
        assert_eq!(report.pen, "inboxpen");
        assert_eq!(report.messages.len(), 4); // raw envelopes list preserved
        assert_eq!(report.files.offers.len(), 1);
        assert!(!report.requests.vault_locked);
        assert!(!report.requests.is_empty());
        assert_eq!(report.requests.join_requests.len(), 1);
        assert_eq!(report.requests.join_requests[0].sas, submitted.sas);

        // Strictly read-only disk assertions!
        let send_envs_after = env_store
            .list_filtered(Some(EnvelopeLane::Direct), Some(SEND_SIGNALING_APP), None, None)
            .unwrap()
            .len();
        assert_eq!(
            send_envs_after, 2,
            "read-only inbox must NOT delete expired hogman.send offer blobs"
        );
        assert_eq!(
            std::fs::read(&replay_path).ok(),
            replay_before,
            "read-only inbox must NOT mutate replay.json"
        );

        // JSON schema preserves `"pen"` & `"messages"` and adds `"files"` & `"requests"` with zero secrets!
        let json_str = serde_json::to_string_pretty(&report).unwrap();
        let json_val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(json_val["pen"], "inboxpen");
        assert!(json_val["messages"].is_array());
        assert_eq!(json_val["files"]["offers"].as_array().unwrap().len(), 1);
        assert_eq!(json_val["requests"]["vault_locked"], false);
        assert_eq!(json_val["requests"]["join_requests"].as_array().unwrap().len(), 1);
        assert!(!json_str.contains("hgd1."), "door key must never appear in inbox JSON");
        assert!(!json_str.contains(opened.door_key.as_str()));

        // Human display renders all 3 sections cleanly, sanitizes ANSI/BiDi, and shows hints!
        let display = format_unified_inbox_display(&report, dir.as_ref(), true, true, true);
        assert!(display.contains("Messages:"), "display:\n{display}");
        assert!(display.contains("Files:"), "display:\n{display}");
        assert!(display.contains("hogman inbox receive"), "display:\n{display}");
        assert!(display.contains("Requests:"), "display:\n{display}");
        assert!(display.contains("hogman inbox approve"), "display:\n{display}");
        assert!(display.contains(&submitted.sas), "display:\n{display}");
        assert!(!display.contains('\x1b'), "ANSI escape leaked into inbox display:\n{display}");
        assert!(!display.contains('\u{202e}'), "BiDi override leaked into inbox display:\n{display}");

        // 2. Now seal the owner vault with a password so it is LOCKED on disk!
        //    Read-only `hogman inbox` MUST report `vault_locked = true` cleanly WITHOUT prompting
        //    or unlocking HGO1, while still rendering messages and files!
        crate::cli::key::lock_pens_with_password(
            &mut store,
            &vault,
            &[gid],
            Some("test-pass-123456!"),
        )
        .unwrap();
        let (locked_report, locked_dir) = collect_unified_inbox_readonly(
            &ctx,
            Some("inboxpen"),
            true,
            true,
            true,
            None,
            now,
        )
        .await
        .expect("read-only unified inbox must succeed on locked HGO1 vault without prompting");
        assert!(
            locked_report.requests.vault_locked,
            "locked HGO1 vault must be reported without prompting"
        );
        assert_eq!(locked_report.files.offers.len(), 1);
        let locked_display =
            format_unified_inbox_display(&locked_report, locked_dir.as_ref(), true, true, true);
        assert!(
            locked_display.contains("vault locked") || locked_display.contains("locked"),
            "locked vault notice must appear in inbox display:\n{locked_display}"
        );

        // Filtered `--file` only renders Files (omits Messages and Requests).
        let (file_only, _) = collect_unified_inbox_readonly(
            &ctx,
            Some("inboxpen"),
            false,
            true,
            false,
            None,
            now,
        )
        .await
        .unwrap();
        assert!(file_only.messages.is_empty());
        assert_eq!(file_only.files.offers.len(), 1);
        assert!(file_only.requests.join_requests.is_empty());
        let file_display = format_unified_inbox_display(&file_only, dir.as_ref(), false, true, false);
        assert!(file_display.contains("Files:") && !file_display.contains("Messages:") && !file_display.contains("Requests:"));

        mock_task.abort();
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
            },
            &mut out,
            CancellationToken::new(),
        )
        .await
        .expect_err("watch without running daemon must exit non-zero");
        assert!(
            err.to_string().contains("hogman daemon is not running"),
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
    async fn inbox_offline_reads_migrate_legacy_v1_inbox_immediately() {
        use crate::config::HogmanConfig;
        use crate::state::{PenClientRecord, atomic_write_private};
        use hogman_dag::{EntryHash, GroupId};
        use url::Url;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir =
            std::env::temp_dir().join(format!("hm-inbox-legacy-cli-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();
        store
            .upsert_pen(PenClientRecord::new_active(
                gid,
                EntryHash::from_bytes([0x66; 32]),
                "legacy-pen".to_owned(),
                "p.hogpen.network".to_owned(),
                sender_pk,
                sender_pk,
                sender_pk,
                1,
                1,
                1,
                1,
                EntryHash::from_bytes([0x66; 32]),
                Url::parse("https://registry.example").unwrap(),
                vec![],
                None,
            ))
            .unwrap();
        drop(store);

        let now = unix_now_secs();
        let dm_id = [0x77u8; 16];
        let shout_id = [0x88u8; 16];
        let legacy_inbox_path = state_dir
            .join("pobox")
            .join(gid.to_hex())
            .join("inbox.json");
        atomic_write_private(
            &legacy_inbox_path,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "shout_cursor": 3,
                "entries": [
                    {
                        "kind": "direct_text",
                        "sender_pubkey_hex": sender_pk.to_hex(),
                        "msg_id_hex": hex::encode(dm_id),
                        "sent_at_unix": now - 60,
                        "received_at_unix": now - 55,
                        "body_text": "offline migrated dm"
                    },
                    {
                        "kind": "pinned_shout",
                        "sender_pubkey_hex": sender_pk.to_hex(),
                        "msg_id_hex": hex::encode(shout_id),
                        "sent_at_unix": now - 40,
                        "received_at_unix": now - 35,
                        "shout_seq": 3,
                        "body_text": "offline migrated shout"
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let ctx = CliContext {
            state_dir: state_dir.clone(),
            using_default_state_dir: false,
            json: true,
            verbose: false,
            allow_insecure_http: false,
            password_file: None,
            config: HogmanConfig::default(),
        };

        // Offline `hogman inbox read` immediately migrates legacy inbox.json and reads the DM.
        let out_file = state_dir.join("migrated_dm.txt");
        run_inbox_read(
            &ctx,
            Some("legacy-pen".to_owned()),
            sender_pk.to_hex(),
            hex::encode(dm_id),
            Some(out_file.clone()),
            false,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&out_file).unwrap(), b"offline migrated dm");
        assert!(
            !legacy_inbox_path.exists(),
            "legacy inbox.json must be zero-wiped after offline migration"
        );

        // Offline `hogman inbox --shouts` also sees the migrated pinned shout.
        run_inbox_shouts(&ctx, Some("legacy-pen".to_owned()), None, None)
            .await
            .unwrap();
        let shouts = query_local_envelopes(
            &state_dir,
            &gid,
            "legacy-pen",
            None,
            Some(EnvelopeLane::Shout),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(shouts.len(), 1);
        assert!(shouts[0].pinned);
        assert_eq!(shouts[0].text.as_deref(), Some("offline migrated shout"));

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn inbox_cli_warns_and_continues_serving_v2_envelopes_when_legacy_inbox_corrupt() {
        use crate::config::HogmanConfig;
        use crate::state::{PenClientRecord, PendingEnvelope, atomic_write_private};
        use hogman_dag::{EntryHash, GroupId};
        use url::Url;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir =
            std::env::temp_dir().join(format!("hm-inbox-corrupt-cli-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let gid = GroupId::generate().unwrap();
        let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();
        store
            .upsert_pen(PenClientRecord::new_active(
                gid,
                EntryHash::from_bytes([0x67; 32]),
                "corrupt-legacy-pen".to_owned(),
                "p.hogpen.network".to_owned(),
                sender_pk,
                sender_pk,
                sender_pk,
                1,
                1,
                1,
                1,
                EntryHash::from_bytes([0x67; 32]),
                Url::parse("https://registry.example").unwrap(),
                vec![],
                None,
            ))
            .unwrap();

        let now = unix_now_secs();
        let dm_id = [0x91u8; 16];
        let shout_id = [0x92u8; 16];
        let env_store = PoboxEnvelopeStore::for_store(&store, gid);
        env_store
            .record_and_store_batch_atomic(
                &[
                    PendingEnvelope {
                        lane: EnvelopeLane::Direct,
                        app: POBOX_APP_DM.to_owned(),
                        sender_pk: *sender_pk.as_bytes(),
                        msg_id: dm_id,
                        sent_at_unix: now - 20,
                        shout_seq: None,
                        pinned: false,
                        payload: b"v2 dm still readable".to_vec(),
                    },
                    PendingEnvelope {
                        lane: EnvelopeLane::Shout,
                        app: POBOX_APP_SHOUT.to_owned(),
                        sender_pk: *sender_pk.as_bytes(),
                        msg_id: shout_id,
                        sent_at_unix: now - 10,
                        shout_seq: Some(1),
                        pinned: false,
                        payload: b"v2 shout still readable".to_vec(),
                    },
                ],
                now,
                Some(1),
            )
            .unwrap();
        drop(store);

        let legacy_inbox_path = state_dir
            .join("pobox")
            .join(gid.to_hex())
            .join("inbox.json");
        let legacy_sent_path = state_dir
            .join("pobox")
            .join(gid.to_hex())
            .join("sent_dms.json");
        atomic_write_private(&legacy_inbox_path, b"{corrupt legacy inbox").unwrap();
        atomic_write_private(
            &legacy_sent_path,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "entries": [{
                    "msg_id_hex": hex::encode([0x93u8; 16]),
                    "recipient": "alice",
                    "sent_at_unix": now - 5,
                    "body_text": "valid sent echo migrated alongside corrupt inbox",
                    "delivered_devices": 1
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        // Warning writer captures exact failing path + move-aside guidance while migrating valid
        // sent_dms.json and leaving corrupt inbox.json untouched.
        let mut warn_buf = Vec::new();
        let emitted = warn_legacy_pobox_migration_to(&env_store, now, &mut warn_buf);
        let warn_text = String::from_utf8(warn_buf).unwrap();
        assert_eq!(emitted.len(), 1);
        assert!(
            warn_text.contains("Warning: ")
                && warn_text.contains(&legacy_inbox_path.display().to_string())
                && warn_text.contains("move it aside"),
            "unexpected stderr warning text: {warn_text}"
        );
        assert!(!legacy_sent_path.exists());
        assert_eq!(
            std::fs::read(&legacy_inbox_path).unwrap(),
            b"{corrupt legacy inbox"
        );

        let ctx = CliContext {
            state_dir: state_dir.clone(),
            using_default_state_dir: false,
            json: true,
            verbose: false,
            allow_insecure_http: false,
            password_file: None,
            config: HogmanConfig::default(),
        };

        // `hogman inbox --shouts`, `hogman inbox read`, and `hogman inbox delete` ALL succeed
        // against the v2 store while corrupt inbox.json remains untouched on disk!
        run_inbox_shouts(&ctx, Some("corrupt-legacy-pen".to_owned()), None, None)
            .await
            .unwrap();

        let out_file = state_dir.join("v2_dm_out.txt");
        run_inbox_read(
            &ctx,
            Some("corrupt-legacy-pen".to_owned()),
            sender_pk.to_hex(),
            hex::encode(dm_id),
            Some(out_file.clone()),
            false,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&out_file).unwrap(), b"v2 dm still readable");

        run_inbox_delete(
            &ctx,
            Some("corrupt-legacy-pen".to_owned()),
            sender_pk.to_hex(),
            hex::encode(dm_id),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(&legacy_inbox_path).unwrap(),
            b"{corrupt legacy inbox",
            "corrupt legacy inbox.json must remain untouched across all inbox CLI operations"
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
